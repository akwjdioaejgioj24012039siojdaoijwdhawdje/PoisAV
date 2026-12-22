//! Checks programs against known malware, away from the service's main loop.
//!
//! The sensor reports programs and scripts that appear, change or are opened
//! ([`ProgramSeen`]). They wait here for a moment, so that a file is complete when it
//! is read, and are then scanned by [`poisav_scan`] on a few background threads.
//! Findings go back to the main loop as [`Scanned`], where the pipeline decides what
//! to do ([`action_for`]).
//!
//! See `docs/scanning.md`.

use std::collections::HashMap;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::time::{Duration, Instant, SystemTime};

use poisav_scan::{
    append_allowed, Clamd, ClamdCheck, Confidence, Finding, Hash, Rules, Scanner, Verdict,
};
use poisav_sensor_etw::ProgramSeen;
use serde::{Deserialize, Serialize};

/// How long a changed file is left alone before it is read.
const SETTLE: Duration = Duration::from_millis(300);
/// A file that keeps changing is read after this long anyway.
const SETTLE_AT_MOST: Duration = Duration::from_secs(3);
/// Files waiting at once.
const MAX_WAITING: usize = 4096;
/// Unchanged files remembered as looked at.
const MAX_SEEN: usize = 50_000;
/// Tries to read a file another program has locked.
const MAX_TRIES: u32 = 6;
/// Files scanned at once. More than one, so that a slow or stuck file doesn't hold up
/// the rest.
const THREADS: usize = 3;
/// How often the rules folder is checked for changes.
const RELOAD_EVERY: Duration = Duration::from_secs(30);
/// How often clamd is asked how it is.
const CLAMD_EVERY: Duration = Duration::from_secs(3600);
/// Age at which clamd's database is called out of date.
const MAX_DATABASE_AGE_DAYS: u64 = 3;

/// What to do about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Stop it if it runs, and quarantine the file.
    Quarantine,
    /// Freeze it if it runs, and ask an administrator.
    Ask,
    /// Tell the administrator.
    Report,
}

/// Decides what to do about a file.
///
/// Removing the wrong file can break Windows, so nothing in a protected folder
/// (Windows, Program Files) is touched. Signatures sometimes match a legitimate
/// program, so a validly signed one is only frozen, unless it is byte for byte a file
/// known to be malware.
pub fn action_for(confidence: Confidence, protected: bool, signed: bool) -> Action {
    match confidence {
        Confidence::Suspicious => Action::Report,
        _ if protected => Action::Report,
        Confidence::Known if signed => Action::Ask,
        Confidence::Known | Confidence::Exact => Action::Quarantine,
    }
}

/// A file in which something was found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scanned {
    /// The file.
    pub path: PathBuf,
    /// The SHA-256 of what was scanned.
    pub sha256: Hash,
    /// What was found.
    pub finding: Finding,
}

/// Checks who is at the other end of a connection: this end's address, clamd's port.
pub type ClamdOwnerCheck = fn(std::net::SocketAddr, u16) -> Result<(), String>;

/// Settings for [`Scanning`].
#[derive(Default)]
pub struct ScanSettings {
    /// Hash lists and YARA rules.
    pub rules_dir: PathBuf,
    /// Where clamd listens on this computer, if it is to be used.
    pub clamd_port: Option<u16>,
    /// Confirms that the connection from the given address to that port ends at the
    /// real clamd.
    pub clamd_check: Option<ClamdOwnerCheck>,
    /// How much of a large file the engines look at. The rest is only hashed.
    pub max_bytes: u64,
    /// PoisAV's own programs. They hold the rules, so the rules match them.
    pub own_programs: Vec<PathBuf>,
    /// Lists the programs running now. They are checked at the start, and again when
    /// the rules change.
    pub running: Option<fn() -> Vec<PathBuf>>,
}

/// How the scanner is doing, for `poisav status`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannerStatus {
    /// Known malware hashes.
    pub hashes: usize,
    /// YARA rules.
    pub yara_rules: usize,
    /// clamd's version and database date, or what is wrong with it. `None` if it
    /// isn't used.
    pub clamd: Option<String>,
    /// Files scanned since the service started.
    pub scanned: u64,
    /// Files waiting.
    pub waiting: usize,
    /// Problems with the rules.
    pub problems: Vec<String>,
}

#[derive(Debug)]
struct Waiting {
    due: Instant,
    since: Instant,
    changed: bool,
    tries: u32,
}

/// Files waiting to be scanned.
#[derive(Debug, Default)]
struct Queue {
    waiting: HashMap<PathBuf, Waiting>,
    scanning: usize,
    stopping: bool,
}

impl Queue {
    /// `false` if there is no room.
    fn add(&mut self, path: PathBuf, changed: bool, now: Instant) -> bool {
        let settled = now + if changed { SETTLE } else { Duration::ZERO };
        if let Some(w) = self.waiting.get_mut(&path) {
            w.changed |= changed;
            w.due = w.due.max(settled).min(w.since + SETTLE_AT_MOST);
            return true;
        }
        if self.waiting.len() >= MAX_WAITING {
            return false;
        }
        self.waiting.insert(
            path,
            Waiting {
                due: settled,
                since: now,
                changed,
                tries: 0,
            },
        );
        true
    }

    /// Puts a file that could not be read back, if it has tries left and nothing
    /// newer is waiting for it.
    fn again(&mut self, path: PathBuf, changed: bool, tries: u32, now: Instant) {
        if tries >= MAX_TRIES || self.waiting.len() >= MAX_WAITING {
            return;
        }
        self.waiting.entry(path).or_insert(Waiting {
            due: now + Duration::from_millis(500 << tries),
            since: now,
            changed,
            tries,
        });
    }

    /// The file that has been due longest, or how long until one is.
    fn next(&mut self, now: Instant) -> Result<(PathBuf, Waiting), Option<Duration>> {
        let Some((path, due)) = self
            .waiting
            .iter()
            .min_by_key(|(_, w)| w.due)
            .map(|(p, w)| (p.clone(), w.due))
        else {
            return Err(None);
        };
        if due > now {
            return Err(Some(due - now));
        }
        let w = self.waiting.remove(&path).expect("just found");
        Ok((path, w))
    }
}

/// A file as it was when it was last looked at.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Stamp {
    size: u64,
    modified: Option<SystemTime>,
}

fn stamp(path: &Path) -> Option<Stamp> {
    let m = path.metadata().ok()?;
    Some(Stamp {
        size: m.len(),
        modified: m.modified().ok(),
    })
}

struct Inner {
    settings: ScanSettings,
    queue: Mutex<Queue>,
    /// Wakes the scan threads. All of them, because one that is woken may only wait
    /// for its next file and leave a later one to nobody.
    wake: Condvar,
    /// Wakes the rules thread to end it. It must not share `wake`, or it could take a
    /// wake-up meant for a scan thread, and the file would wait.
    ending: Condvar,
    scanner: RwLock<Arc<Scanner>>,
    /// Files in which nothing to act on was found. Only used when a file is opened:
    /// one that changed is always scanned, so faking its date doesn't help.
    seen: Mutex<HashMap<PathBuf, Stamp>>,
    status: Mutex<ScannerStatus>,
    results: Sender<Scanned>,
}

/// The running scanner.
pub struct Scanning {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for Scanning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scanning").finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Scanning {
    /// Loads the rules and starts the threads. Findings are sent to `results`.
    pub fn start(settings: ScanSettings, results: Sender<Scanned>) -> std::io::Result<Self> {
        let mut status = ScannerStatus::default();
        let scanner = build(&settings, &mut status);
        let print = fingerprint(&settings.rules_dir);
        let inner = Arc::new(Inner {
            settings,
            queue: Mutex::default(),
            wake: Condvar::new(),
            ending: Condvar::new(),
            scanner: RwLock::new(Arc::new(scanner)),
            seen: Mutex::default(),
            status: Mutex::new(status),
            results,
        });
        let scanning = Scanning {
            inner: inner.clone(),
        };
        inner.add_running();
        for _ in 0..THREADS {
            let inner = inner.clone();
            std::thread::Builder::new()
                .name("poisav-scan".into())
                .spawn(move || inner.work())?;
        }
        std::thread::Builder::new()
            .name("poisav-rules".into())
            .spawn(move || inner.keep_rules_fresh(print))?;
        Ok(scanning)
    }

    /// Queues a file. `false` if too many are waiting, so this one was skipped.
    pub fn add(&self, seen: ProgramSeen) -> bool {
        let added = lock(&self.inner.queue).add(seen.path, seen.changed, Instant::now());
        self.inner.wake.notify_all();
        added
    }

    /// Scans these files again, for when watch-only mode ends.
    pub fn scan_again(&self, files: Vec<PathBuf>) {
        for path in files {
            self.add(ProgramSeen {
                path,
                changed: true,
            });
        }
    }

    /// Whether files are waiting or being scanned.
    pub fn is_busy(&self) -> bool {
        let queue = lock(&self.inner.queue);
        queue.scanning > 0 || !queue.waiting.is_empty()
    }

    /// How it is doing.
    pub fn status(&self) -> ScannerStatus {
        let mut s = lock(&self.inner.status).clone();
        s.waiting = lock(&self.inner.queue).waiting.len();
        s
    }

    /// Accepts the file with this hash, while the service runs. `false` if it already
    /// was.
    pub fn allow(&self, hash: Hash) -> bool {
        self.inner.scanner().allow(hash)
    }

    /// Undoes [`allow`](Self::allow).
    pub fn disallow(&self, hash: &Hash) {
        self.inner.scanner().disallow(hash);
    }

    /// Writes down that the file with this hash is accepted, for good.
    pub fn remember_allowed(&self, hash: &Hash, note: &str) -> std::io::Result<()> {
        append_allowed(&self.inner.settings.rules_dir, hash, note)
    }
}

impl Drop for Scanning {
    fn drop(&mut self) {
        lock(&self.inner.queue).stopping = true;
        self.inner.wake.notify_all();
        self.inner.ending.notify_all();
    }
}

fn build(settings: &ScanSettings, status: &mut ScannerStatus) -> Scanner {
    let (rules, problems) = Rules::load(Some(&settings.rules_dir));
    status.hashes = rules.hash_count();
    status.yara_rules = rules.yara_count();
    status.problems = problems;
    let mut scanner = rules.into_scanner();
    scanner.set_max_bytes(settings.max_bytes);
    if let Some(clamd) = clamd(settings) {
        scanner.add_engine(Box::new(clamd));
    }
    for own in &settings.own_programs {
        if let Ok(hash) = poisav_scan::hash_file(own) {
            scanner.allow(hash);
        }
    }
    scanner
}

fn clamd(settings: &ScanSettings) -> Option<Clamd> {
    let port = settings.clamd_port?;
    let clamd = Clamd::new(port);
    Some(match settings.clamd_check {
        Some(check) => clamd.with_check(Box::new(move |ours| check(ours, port)) as ClamdCheck),
        None => clamd,
    })
}

/// Changes when a file in the rules folder does.
fn fingerprint(folder: &Path) -> Vec<(PathBuf, Option<Stamp>)> {
    let mut files: Vec<_> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .map(|p| (p.clone(), stamp(&p)))
        .collect();
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

impl Inner {
    fn scanner(&self) -> Arc<Scanner> {
        self.scanner
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    fn add_running(&self) {
        let Some(running) = self.settings.running else {
            return;
        };
        let programs = running();
        let mut queue = lock(&self.queue);
        for path in programs {
            queue.add(path, false, Instant::now());
        }
        drop(queue);
        self.wake.notify_all();
    }

    fn work(&self) {
        loop {
            let (path, job) = {
                let mut queue = lock(&self.queue);
                loop {
                    if queue.stopping {
                        return;
                    }
                    let wait = match queue.next(Instant::now()) {
                        Ok(job) => {
                            queue.scanning += 1;
                            break job;
                        }
                        Err(wait) => wait.unwrap_or(Duration::from_secs(3600)),
                    };
                    queue = self
                        .wake
                        .wait_timeout(queue, wait)
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
            };
            self.scan(path, job);
            lock(&self.queue).scanning -= 1;
        }
    }

    fn scan(&self, path: PathBuf, job: Waiting) {
        let before = stamp(&path);
        if !job.changed && before.is_some() && lock(&self.seen).get(&path) == before.as_ref() {
            return;
        }
        let scan = match self.scanner().scan(&path) {
            Ok(s) => s,
            Err(e) if e.kind() == ErrorKind::NotFound => return,
            Err(_) => {
                lock(&self.queue).again(path, job.changed, job.tries + 1, Instant::now());
                self.wake.notify_all();
                return;
            }
        };
        lock(&self.status).scanned += 1;
        let finding = match scan.verdict {
            Verdict::Found(f) => Some(f),
            Verdict::Clean | Verdict::Allowed => None,
        };
        // Something to act on is reported each time: it may be about to start.
        let act = finding
            .as_ref()
            .is_some_and(|f| f.confidence > Confidence::Suspicious);
        if !act && scan.errors.is_empty() {
            if let Some(stamp) = before {
                let mut seen = lock(&self.seen);
                if seen.len() >= MAX_SEEN {
                    seen.clear();
                }
                seen.insert(path.clone(), stamp);
            }
        }
        if let Some(finding) = finding {
            let _ = self.results.send(Scanned {
                path: as_on_disk(path),
                sha256: scan.sha256,
                finding,
            });
        }
    }

    fn keep_rules_fresh(&self, mut print: Vec<(PathBuf, Option<Stamp>)>) {
        let mut clamd_asked: Option<Instant> = None;
        loop {
            if self.settings.clamd_port.is_some()
                && clamd_asked.is_none_or(|t| t.elapsed() >= CLAMD_EVERY)
            {
                clamd_asked = Some(Instant::now());
                let state = clamd_state(clamd(&self.settings).map(|c| c.version()));
                lock(&self.status).clamd = state;
            }
            let until = Instant::now() + RELOAD_EVERY;
            let mut queue = lock(&self.queue);
            while !queue.stopping {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                queue = self
                    .ending
                    .wait_timeout(queue, left)
                    .unwrap_or_else(|e| e.into_inner())
                    .0;
            }
            if queue.stopping {
                return;
            }
            drop(queue);
            let now = fingerprint(&self.settings.rules_dir);
            if now != print {
                print = now;
                let mut status = lock(&self.status).clone();
                let scanner = Arc::new(build(&self.settings, &mut status));
                *self.scanner.write().unwrap_or_else(|e| e.into_inner()) = scanner;
                let mut s = lock(&self.status);
                s.hashes = status.hashes;
                s.yara_rules = status.yara_rules;
                s.problems = status.problems;
                drop(s);
                // New rules may know files that were fine before.
                lock(&self.seen).clear();
                self.add_running();
            }
        }
    }
}

fn clamd_state(version: Option<Result<String, String>>) -> Option<String> {
    let version = match version? {
        Ok(v) => v,
        Err(e) => return Some(format!("NOT working: {e}")),
    };
    let age = poisav_scan::database_age_days(&version, SystemTime::now());
    Some(match age {
        Some(days) if days > MAX_DATABASE_AGE_DAYS => {
            format!("{version} (OUT OF DATE by {days} days; is freshclam running?)")
        }
        _ => version,
    })
}

/// The sensor's paths are in lower case. This is the file's name as Windows shows it,
/// so a restored file gets its own name back.
fn as_on_disk(path: PathBuf) -> PathBuf {
    let Ok(full) = std::fs::canonicalize(&path) else {
        return path;
    };
    let full = full.to_string_lossy();
    let full = full.strip_prefix(r"\\?\").unwrap_or(&full);
    // Something else means a link on the way; then the path as reported is right.
    if full.to_lowercase() == path.to_string_lossy().to_lowercase() {
        PathBuf::from(full)
    } else {
        path
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver};

    #[test]
    fn what_is_done_depends_on_certainty_place_and_signature() {
        use Action::*;
        use Confidence::*;
        for (confidence, protected, signed, action) in [
            (Exact, false, false, Quarantine),
            (Exact, false, true, Quarantine),
            (Exact, true, true, Report),
            (Known, false, false, Quarantine),
            (Known, false, true, Ask),
            (Known, true, false, Report),
            (Suspicious, false, false, Report),
        ] {
            assert_eq!(
                action_for(confidence, protected, signed),
                action,
                "{confidence:?} {protected} {signed}"
            );
        }
    }

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn a_changed_file_waits_until_it_is_complete_but_not_forever() {
        let (mut q, t) = (Queue::default(), Instant::now());
        let ms = Duration::from_millis;
        assert!(q.add(p("a"), true, t));
        assert_eq!(q.next(t).unwrap_err(), Some(ms(300)));
        q.add(p("a"), true, t + ms(200));
        assert_eq!(q.next(t + ms(300)).unwrap_err(), Some(ms(200)));
        assert_eq!(q.next(t + ms(500)).unwrap().0, p("a"));
        // Changing it all the time doesn't keep it from being scanned.
        for i in 0..100 {
            q.add(p("b"), true, t + ms(i * 100));
        }
        assert!(q.next(t + SETTLE_AT_MOST).is_ok());
        // One that is only opened doesn't wait.
        q.add(p("c"), false, t);
        assert!(q.next(t).is_ok());
    }

    #[test]
    fn a_locked_file_is_tried_again_a_few_times() {
        let (mut q, t) = (Queue::default(), Instant::now());
        let mut tries = 0;
        let mut now = t;
        q.add(p("a"), false, t);
        while let Some((path, w)) = {
            now += Duration::from_secs(60);
            q.next(now).ok()
        } {
            tries += 1;
            q.again(path, w.changed, w.tries + 1, now);
        }
        assert_eq!(tries, MAX_TRIES);
    }

    #[test]
    fn the_queue_is_bounded() {
        let (mut q, t) = (Queue::default(), Instant::now());
        let added = (0..5000)
            .filter(|i| q.add(p(&i.to_string()), false, t))
            .count();
        assert_eq!(added, MAX_WAITING);
        assert!(q.add(p("1"), true, t), "one already waiting is updated");
    }

    struct Fixture {
        dir: tempfile::TempDir,
        scanning: Scanning,
        results: Receiver<Scanned>,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let rules = dir.path().join("rules");
        std::fs::create_dir(&rules).unwrap();
        std::fs::write(
            rules.join("t.yar"),
            r#"rule Bad { meta: poisav_action = "quarantine" strings: $a = "bad stuff" condition: $a }
               rule Odd { strings: $a = "odd stuff" condition: $a }"#,
        )
        .unwrap();
        let (tx, results) = channel();
        let scanning = Scanning::start(
            ScanSettings {
                rules_dir: rules,
                max_bytes: 1 << 20,
                ..Default::default()
            },
            tx,
        )
        .unwrap();
        Fixture {
            dir,
            scanning,
            results,
        }
    }

    impl Fixture {
        fn seen(&self, name: &str, changed: bool) {
            assert!(self.scanning.add(ProgramSeen {
                path: self.dir.path().join(name),
                changed,
            }));
        }
        fn result(&self) -> Option<Scanned> {
            self.results.recv_timeout(Duration::from_secs(10)).ok()
        }
        fn wait_scanned(&self, n: u64) {
            for _ in 0..1000 {
                if self.scanning.status().scanned >= n {
                    return;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("only {:?}", self.scanning.status());
        }
    }

    #[test]
    fn findings_arrive_and_clean_files_are_silent() {
        let f = fixture();
        std::fs::write(f.dir.path().join("ok.exe"), "nothing here").unwrap();
        f.seen("ok.exe", true);
        f.wait_scanned(1);
        std::fs::write(f.dir.path().join("bad.exe"), "some bad stuff").unwrap();
        f.seen("bad.exe", true);
        f.seen("gone.exe", true);
        let got = f.result().unwrap();
        assert!(got.path.ends_with("bad.exe"));
        assert_eq!(got.finding.name, "Bad");
        assert!(f.results.try_recv().is_err());
        assert!(f.scanning.status().yara_rules >= 2);
    }

    #[test]
    fn malware_is_reported_every_time_but_an_oddity_once_until_it_changes() {
        let f = fixture();
        std::fs::write(f.dir.path().join("bad.exe"), "some bad stuff").unwrap();
        std::fs::write(f.dir.path().join("odd.exe"), "some odd stuff").unwrap();
        for _ in 0..2 {
            f.seen("bad.exe", false);
            assert_eq!(f.result().unwrap().finding.name, "Bad");
        }
        f.seen("odd.exe", false);
        assert_eq!(f.result().unwrap().finding.name, "Odd");
        f.seen("odd.exe", false);
        f.seen("bad.exe", false);
        assert_eq!(
            f.result().unwrap().finding.name,
            "Bad",
            "odd.exe was skipped"
        );
        f.seen("odd.exe", true);
        assert_eq!(f.result().unwrap().finding.name, "Odd");
    }

    #[test]
    fn own_programs_are_accepted() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("poisav.exe");
        std::fs::write(dir.path().join("t.yar"), "rule All { condition: true }").unwrap();
        std::fs::write(&own, "our rules").unwrap();
        let settings = ScanSettings {
            rules_dir: dir.path().into(),
            max_bytes: 1 << 20,
            own_programs: vec![own.clone()],
            ..Default::default()
        };
        let s = build(&settings, &mut ScannerStatus::default());
        assert_eq!(s.scan(&own).unwrap().verdict, Verdict::Allowed);
    }

    #[test]
    fn an_old_clamd_database_is_pointed_out() {
        let v = "ClamAV 1.5.1/27850/Mon Dec 21 09:24:12 2020".to_string();
        assert!(clamd_state(Some(Ok(v))).unwrap().contains("OUT OF DATE"));
        assert!(clamd_state(Some(Err("x".into())))
            .unwrap()
            .contains("NOT working"));
        assert_eq!(clamd_state(None), None);
    }
}

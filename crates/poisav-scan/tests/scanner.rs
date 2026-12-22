//! The scanner with its real engines, over temporary files, and against a fake
//! clamd on localhost.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use poisav_scan::{
    append_allowed, database_age_days, parse_sha256, Clamd, Confidence, Engine, Finding, Rules,
    Sample, Scanner, Verdict,
};
use sha2::{Digest, Sha256};

const HARMLESS: &[u8] = b"MZ pretend program for the scanner tests";

fn sha(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

struct Dir(tempfile::TempDir);

impl Dir {
    fn new() -> Dir {
        Dir(tempfile::tempdir().unwrap())
    }
    fn file(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.0.path().join(name);
        fs::write(&p, data).unwrap();
        p
    }
    fn path(&self) -> &Path {
        self.0.path()
    }
}

/// A scanner with the built-in rules and the ones in `rules`.
fn scanner(rules: &Dir) -> Scanner {
    let (rules, problems) = Rules::load(Some(rules.path()));
    assert!(problems.is_empty(), "{problems:?}");
    rules.into_scanner()
}

fn found(s: &Scanner, path: &Path) -> Option<Finding> {
    match s.scan(path).unwrap().verdict {
        Verdict::Found(f) => Some(f),
        _ => None,
    }
}

/// The EICAR test file, put together here so this source isn't mistaken for it.
fn eicar() -> Vec<u8> {
    [
        r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR",
        "-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*",
    ]
    .concat()
    .into_bytes()
}

#[test]
fn the_eicar_test_file_is_found_without_any_rules_folder() {
    let d = Dir::new();
    let f = found(&scanner(&Dir::new()), &d.file("test.com", &eicar())).unwrap();
    assert_eq!(f.name, "EICAR test file");
    assert_eq!(f.confidence, Confidence::Exact);
}

#[test]
fn a_hash_list_finds_exactly_the_listed_file() {
    let (rules, d) = (Dir::new(), Dir::new());
    rules.file(
        "mine.sha256",
        format!(
            "# my list\n\n{}  Test.Harmless\n",
            sha(HARMLESS).to_uppercase()
        )
        .as_bytes(),
    );
    let s = scanner(&rules);
    let f = found(&s, &d.file("a.exe", HARMLESS)).unwrap();
    assert_eq!(
        (f.engine.as_str(), f.name.as_str()),
        ("hash list", "Test.Harmless")
    );
    assert_eq!(f.confidence, Confidence::Exact);
    assert_eq!(found(&s, &d.file("b.exe", b"MZ something else")), None);
}

#[test]
fn abuse_ch_exports_can_be_dropped_in_as_they_are() {
    let (rules, d) = (Dir::new(), Dir::new());
    rules.file(
        "recent.txt",
        format!(
            "################\r\n# MalwareBazaar recent\r\n#\r\n{}\r\n",
            sha(HARMLESS)
        )
        .as_bytes(),
    );
    let f = found(&scanner(&rules), &d.file("a.exe", HARMLESS)).unwrap();
    assert_eq!(f.name, "listed in recent.txt");
}

#[test]
fn broken_lines_and_rules_are_reported_and_the_rest_still_works() {
    let (rules, d) = (Dir::new(), Dir::new());
    rules.file(
        "mine.sha256",
        format!("not a hash\n{}\n", sha(HARMLESS)).as_bytes(),
    );
    rules.file("broken.yar", b"rule oops { condition: }");
    rules.file(
        "good.yar",
        br#"rule Good { strings: $a = "needle in here" condition: $a }"#,
    );
    let (loaded, problems) = Rules::load(Some(rules.path()));
    assert_eq!(problems.len(), 2, "{problems:?}");
    assert!(problems
        .iter()
        .any(|p| p.contains("mine.sha256") && p.contains("line 1")));
    assert!(problems.iter().any(|p| p.contains("broken.yar")));
    let s = loaded.into_scanner();
    assert!(found(&s, &d.file("a.exe", HARMLESS)).is_some());
    assert!(found(&s, &d.file("b.exe", b"a needle in here somewhere")).is_some());
}

#[test]
fn yara_rules_only_report_unless_they_ask_for_quarantine() {
    let (rules, d) = (Dir::new(), Dir::new());
    rules.file(
        "mine.yar",
        br#"
rule Report { strings: $a = "only report me" condition: $a }
rule Remove {
  meta:
    description = "a test"
    poisav_action = "quarantine"
  strings: $a = "remove me" condition: $a
}"#,
    );
    let s = scanner(&rules);
    let f = found(&s, &d.file("a.ps1", b"please only report me")).unwrap();
    assert_eq!(
        (f.name.as_str(), f.confidence),
        ("Report", Confidence::Suspicious)
    );
    // The stronger of two matches counts.
    let f = found(&s, &d.file("b.ps1", b"only report me, no: remove me")).unwrap();
    assert_eq!(
        (f.name.as_str(), f.confidence),
        ("Remove", Confidence::Known)
    );
    assert_eq!(f.description.as_deref(), Some("a test"));
}

#[test]
fn rules_cannot_read_other_files() {
    let rules = Dir::new();
    rules.file("other.txt", b"");
    rules.file(
        "inc.yar",
        br#"include "other.yar" rule A { condition: true }"#,
    );
    let (_, problems) = Rules::load(Some(rules.path()));
    assert_eq!(problems.len(), 1, "{problems:?}");
}

#[test]
fn built_in_rules_spot_a_script_that_destroys_backups() {
    let d = Dir::new();
    let s = scanner(&Dir::new());
    let script = [
        "vssadmin delete sha",
        "dows /all /quiet\r\nwmic shadow",
        "copy delete\r\n",
        "bcdedit /set {default} recovery",
        "enabled No\r\nwbadmin delete cata",
        "log -quiet\r\n",
    ]
    .concat();
    let f = found(&s, &d.file("run.bat", script.as_bytes())).unwrap();
    assert_eq!(f.confidence, Confidence::Suspicious);
    // One of them alone is ordinary administration.
    let one = ["vssadmin delete sha", "dows /for=C: /oldest\r\n"].concat();
    assert_eq!(found(&s, &d.file("clean.bat", one.as_bytes())), None);
}

#[test]
fn an_allowed_file_is_never_reported() {
    let (rules, d) = (Dir::new(), Dir::new());
    rules.file("mine.sha256", sha(HARMLESS).as_bytes());
    let file = d.file("a.exe", HARMLESS);
    let s = scanner(&rules);
    assert!(found(&s, &file).is_some());
    let hash = parse_sha256(&sha(HARMLESS)).unwrap();
    s.allow(hash);
    assert_eq!(s.scan(&file).unwrap().verdict, Verdict::Allowed);
    s.disallow(&hash);
    assert!(found(&s, &file).is_some());
    // Written down, it stays allowed in a new scanner.
    append_allowed(rules.path(), &hash, "restored a.exe\nfake").unwrap();
    append_allowed(rules.path(), &hash, "again").unwrap();
    let text = fs::read_to_string(rules.path().join("allowed.sha256")).unwrap();
    assert_eq!(
        text.lines().filter(|l| l.contains(&sha(HARMLESS))).count(),
        1
    );
    assert_eq!(
        scanner(&rules).scan(&file).unwrap().verdict,
        Verdict::Allowed
    );
}

struct Counting(Arc<AtomicUsize>, Result<(), String>);
impl Engine for Counting {
    fn name(&self) -> &str {
        "counting"
    }
    fn scan(&self, _: &Sample<'_>) -> Result<Option<Finding>, String> {
        self.0.fetch_add(1, Ordering::SeqCst);
        self.1.clone().map(|()| None)
    }
}

#[test]
fn the_same_contents_are_scanned_once_but_failures_are_tried_again() {
    let d = Dir::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let mut s = scanner(&Dir::new());
    s.add_engine(Box::new(Counting(calls.clone(), Ok(()))));
    s.scan(&d.file("a.exe", HARMLESS)).unwrap();
    s.scan(&d.file("copy.exe", HARMLESS)).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    s.scan(&d.file("a.exe", b"MZ changed")).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let calls = Arc::new(AtomicUsize::new(0));
    let mut s = scanner(&Dir::new());
    s.add_engine(Box::new(Counting(calls.clone(), Err("down".into()))));
    let scan = s.scan(&d.file("a.exe", HARMLESS)).unwrap();
    assert_eq!(scan.errors, ["counting: down"]);
    s.scan(&d.file("a.exe", HARMLESS)).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

/// Malware is often padded past an antivirus's size limit.
#[test]
fn a_file_over_the_size_limit_is_still_checked() {
    let (rules, d) = (Dir::new(), Dir::new());
    let mut big = b"remove me ".to_vec();
    big.resize(5000, 0);
    let mut listed = b"other ".to_vec();
    listed.resize(5000, 1);
    rules.file("mine.sha256", sha(&listed).as_bytes());
    rules.file(
        "mine.yar",
        br#"rule R { strings: $a = "remove me" condition: $a }"#,
    );
    let mut s = scanner(&rules);
    s.set_max_bytes(1000);
    assert!(
        found(&s, &d.file("big.exe", &big)).is_some(),
        "its start is matched"
    );
    assert!(
        found(&s, &d.file("listed.exe", &listed)).is_some(),
        "all of it is hashed"
    );
}

/// Answers each connection with `answer`, after reading the whole stream.
fn fake_clamd(answer: &'static [u8]) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let t = std::thread::spawn(move || {
        let (mut c, _) = l.accept().unwrap();
        let mut cmd = [0u8; 10];
        c.read_exact(&mut cmd).unwrap();
        assert_eq!(&cmd, b"zINSTREAM\0");
        let mut got = Vec::new();
        loop {
            let mut len = [0u8; 4];
            c.read_exact(&mut len).unwrap();
            let len = u32::from_be_bytes(len) as usize;
            if len == 0 {
                break;
            }
            let at = got.len();
            got.resize(at + len, 0);
            c.read_exact(&mut got[at..]).unwrap();
        }
        c.write_all(answer).unwrap();
        got
    });
    (port, t)
}

fn sample(data: &[u8]) -> Sample<'_> {
    Sample {
        data,
        sha256: Sha256::digest(data).into(),
        truncated: false,
    }
}

#[test]
fn clamd_answers_are_understood() {
    let data = vec![7u8; 200_000];
    let (port, t) = fake_clamd(b"stream: OK\0");
    assert_eq!(Clamd::new(port).scan(&sample(&data)), Ok(None));
    assert_eq!(t.join().unwrap(), data, "the whole file is sent, in chunks");

    let (port, _t) = fake_clamd(b"stream: Win.Trojan.Agent-1 FOUND\0");
    let f = Clamd::new(port).scan(&sample(&data)).unwrap().unwrap();
    assert_eq!(
        (f.name.as_str(), f.confidence),
        ("Win.Trojan.Agent-1", Confidence::Known)
    );

    for guess in [
        &b"stream: PUA.Win.Packer.Upx-1 FOUND\0"[..],
        b"stream: Heuristics.Broken.Executable FOUND\0",
    ] {
        let (port, _t) = fake_clamd(guess);
        let f = Clamd::new(port).scan(&sample(&data)).unwrap().unwrap();
        assert_eq!(f.confidence, Confidence::Suspicious);
    }

    let (port, _t) = fake_clamd(b"INSTREAM size limit exceeded. ERROR\0");
    let e = Clamd::new(port).scan(&sample(&data)).unwrap_err();
    assert!(e.contains("size limit"), "{e}");
}

#[test]
fn a_missing_clamd_is_an_error_and_not_a_clean_result() {
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let c = Clamd::new(port);
    assert!(c.scan(&sample(b"x")).unwrap_err().contains("not reachable"));
}

#[test]
fn allowing_a_file_twice_is_noticed() {
    let (rules, _) = Rules::load(None);
    let s = rules.into_scanner();
    assert!(s.allow([1; 32]) && !s.allow([1; 32]));
    s.disallow(&[1; 32]);
    assert!(s.allow([1; 32]));
}

#[test]
fn nothing_is_sent_to_a_program_that_fails_the_check() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let c = Clamd::new(port).with_check(Box::new(|ours| Err(format!("not clamd: {ours}"))));
    let error = c.scan(&sample(b"private")).unwrap_err();
    let (mut other_end, ours) = l.accept().unwrap();
    assert_eq!(
        error,
        format!("not clamd: {ours}"),
        "the check sees this connection"
    );
    let mut got = Vec::new();
    let _ = other_end.read_to_end(&mut got);
    assert!(got.is_empty());
}

#[test]
fn the_age_of_the_clamd_database_is_read_from_its_version() {
    // 2026-12-22 12:00 UTC
    let now = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_797_940_800);
    let age = |v: &str| database_age_days(v, now);
    assert_eq!(age("ClamAV 1.5.1/27850/Mon Dec 21 09:24:12 2026"), Some(1));
    assert_eq!(
        age("ClamAV 1.5.1/27850/Sun Mar  1 09:24:12 2026"),
        Some(296)
    );
    assert_eq!(age("ClamAV 1.5.1"), None);
    assert_eq!(age(""), None);
}

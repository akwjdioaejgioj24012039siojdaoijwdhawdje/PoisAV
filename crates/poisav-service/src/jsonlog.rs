//! The JSON-lines log: one JSON object per line in
//! `%ProgramData%\PoisAV\Logs\poisav-YYYY-MM-DD.jsonl`.
//!
//! - A new file starts every day (UTC).
//! - If a day's file reaches the size cap, the next one is
//!   `poisav-YYYY-MM-DD.1.jsonl`, then `.2`, ...
//! - Files older than the retention period are deleted, and so are the oldest
//!   files whenever all of them together exceed the total cap.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::Value;

use crate::clock::Clock;
use crate::events::{Event, EventSink};

const DAY_MS: u64 = 86_400_000;

/// Limits for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Start a new file when the current one reaches this size.
    pub max_file_bytes: u64,
    /// Delete the oldest files while all together exceed this.
    pub max_total_bytes: u64,
    /// Delete files from days older than this. 0 keeps them forever.
    pub retention_days: u32,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_file_bytes: 10 * 1024 * 1024,
            max_total_bytes: 200 * 1024 * 1024,
            retention_days: 30,
        }
    }
}

struct Current {
    day: u64,
    path: PathBuf,
    file: File,
    size: u64,
}

/// The JSON-lines log.
pub struct JsonLog<C: Clock> {
    dir: PathBuf,
    limits: Limits,
    clock: C,
    current: Mutex<Option<Current>>,
}

/// `YYYY-MM-DD` for a day number (days since 1970).
fn date(day: u64) -> String {
    crate::format_utc(std::time::UNIX_EPOCH + std::time::Duration::from_millis(day * DAY_MS))[..10]
        .to_string()
}

/// The day number and part of a log file name, if it is one of ours.
fn parse_name(name: &str) -> Option<(String, u32)> {
    let rest = name.strip_prefix("poisav-")?.strip_suffix(".jsonl")?;
    let (d, part) = match rest.split_once('.') {
        Some((d, p)) => (d, p.parse().ok()?),
        None => (rest, 0),
    };
    (d.len() == 10 && d.as_bytes()[4] == b'-' && d.as_bytes()[7] == b'-')
        .then(|| (d.to_string(), part))
}

impl<C: Clock> JsonLog<C> {
    /// A log in `dir` (created when first written).
    pub fn new(dir: impl Into<PathBuf>, limits: Limits, clock: C) -> Self {
        JsonLog {
            dir: dir.into(),
            limits,
            clock,
            current: Mutex::new(None),
        }
    }

    /// The folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Writes one JSON value as a line.
    pub fn write_value(&self, value: &Value) -> std::io::Result<()> {
        let mut line = serde_json::to_vec(value).map_err(std::io::Error::other)?;
        line.push(b'\n');
        let day = self.clock.now_ms() / DAY_MS;
        let mut guard = self
            .current
            .lock()
            .map_err(|_| std::io::Error::other("log lock poisoned"))?;
        let rotate = match guard.as_ref() {
            None => true,
            Some(c) => c.day != day || c.size + line.len() as u64 > self.limits.max_file_bytes,
        };
        if rotate {
            *guard = None;
            let current = self.open(day, line.len() as u64)?;
            *guard = Some(current);
            self.prune(guard.as_ref().map(|c| c.path.as_path()), line.len() as u64);
        }
        let c = guard.as_mut().expect("opened above");
        c.file.write_all(&line)?;
        c.size += line.len() as u64;
        Ok(())
    }

    /// Opens the first file for `day` with room for `need` more bytes.
    fn open(&self, day: u64, need: u64) -> std::io::Result<Current> {
        std::fs::create_dir_all(&self.dir)?;
        let d = date(day);
        for part in 0u32.. {
            let name = if part == 0 {
                format!("poisav-{d}.jsonl")
            } else {
                format!("poisav-{d}.{part}.jsonl")
            };
            let path = self.dir.join(name);
            let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
            // An empty file always takes the line, even one larger than the cap.
            if size > 0 && size + need > self.limits.max_file_bytes {
                continue;
            }
            let file = OpenOptions::new().create(true).append(true).open(&path)?;
            return Ok(Current {
                day,
                path,
                file,
                size,
            });
        }
        unreachable!("u32 parts run out")
    }

    /// Our log files, oldest first: (date, part, path, size).
    fn files(&self) -> Vec<(String, u32, PathBuf, u64)> {
        let mut out: Vec<_> = std::fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let (d, part) = parse_name(e.file_name().to_str()?)?;
                let size = e.metadata().ok()?.len();
                Some((d, part, e.path(), size))
            })
            .collect();
        out.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
        out
    }

    /// Deletes files past the retention period, then the oldest while over the
    /// total cap, counting `reserve` bytes about to be written. Never deletes
    /// `keep`.
    fn prune(&self, keep: Option<&Path>, reserve: u64) {
        let today = self.clock.now_ms() / DAY_MS;
        let mut files = self.files();
        if self.limits.retention_days > 0 {
            let oldest_kept = date(today.saturating_sub(u64::from(self.limits.retention_days)));
            files.retain(|(d, _, path, _)| {
                if *d < oldest_kept && Some(path.as_path()) != keep {
                    let _ = std::fs::remove_file(path);
                    false
                } else {
                    true
                }
            });
        }
        let mut total: u64 = files.iter().map(|f| f.3).sum::<u64>() + reserve;
        for (_, _, path, size) in &files {
            if total <= self.limits.max_total_bytes {
                break;
            }
            if Some(path.as_path()) == keep {
                continue;
            }
            if std::fs::remove_file(path).is_ok() {
                total -= size;
            }
        }
    }

    /// The log file names, oldest first (for tests and status).
    pub fn file_names(&self) -> Vec<String> {
        self.files()
            .into_iter()
            .filter_map(|f| f.2.file_name()?.to_str().map(str::to_string))
            .collect()
    }
}

impl<C: Clock> EventSink for JsonLog<C> {
    fn write(&self, event: &Event) {
        let _ = self.write_value(&event.to_json(self.clock.now_ms()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::FakeClock;
    use crate::events::EventId;

    // 2026-12-02 00:00 UTC.
    const DEC_2: u64 = 1_796_169_600_000;

    #[test]
    fn writes_one_json_object_per_line() {
        let dir = tempfile::tempdir().unwrap();
        let clock = FakeClock::new(DEC_2 + 5_000);
        let log = JsonLog::new(dir.path(), Limits::default(), &clock);
        log.write(&Event::new(EventId::ServiceStarted, "up").field("pid", 1));
        log.write(&Event::new(EventId::ServiceStopped, "down"));
        let text = std::fs::read_to_string(dir.path().join("poisav-2026-12-02.jsonl")).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["event_id"], 1000);
        assert_eq!(lines[0]["fields"]["pid"], 1);
        assert_eq!(lines[1]["event_id"], 1001);
    }

    #[test]
    fn a_new_file_each_day() {
        let dir = tempfile::tempdir().unwrap();
        let clock = FakeClock::new(DEC_2);
        let log = JsonLog::new(dir.path(), Limits::default(), &clock);
        log.write(&Event::new(EventId::ServiceStarted, "a"));
        clock.advance(DAY_MS);
        log.write(&Event::new(EventId::ServiceStarted, "b"));
        assert_eq!(
            log.file_names(),
            ["poisav-2026-12-02.jsonl", "poisav-2026-12-03.jsonl"]
        );
    }

    #[test]
    fn size_cap_starts_numbered_parts() {
        let dir = tempfile::tempdir().unwrap();
        let clock = FakeClock::new(DEC_2);
        let limits = Limits {
            max_file_bytes: 400,
            ..Limits::default()
        };
        let log = JsonLog::new(dir.path(), limits, &clock);
        for _ in 0..10 {
            log.write(&Event::new(EventId::DecoyAccess, "x".repeat(100)));
        }
        let names = log.file_names();
        assert!(names.len() > 2, "{names:?}");
        assert_eq!(names[0], "poisav-2026-12-02.jsonl");
        assert_eq!(names[1], "poisav-2026-12-02.1.jsonl");
        for n in &names {
            let size = std::fs::metadata(dir.path().join(n)).unwrap().len();
            assert!(size <= 400, "{n} is {size} bytes");
        }
    }

    #[test]
    fn old_days_are_deleted_after_the_retention_period() {
        let dir = tempfile::tempdir().unwrap();
        let clock = FakeClock::new(DEC_2);
        let limits = Limits {
            retention_days: 2,
            ..Limits::default()
        };
        let log = JsonLog::new(dir.path(), limits, &clock);
        for _ in 0..5 {
            log.write(&Event::new(EventId::ServiceStarted, "tick"));
            clock.advance(DAY_MS);
        }
        log.write(&Event::new(EventId::ServiceStarted, "tick"));
        // Today is Dec 7: Dec 5, 6 and 7 are kept.
        assert_eq!(
            log.file_names(),
            [
                "poisav-2026-12-05.jsonl",
                "poisav-2026-12-06.jsonl",
                "poisav-2026-12-07.jsonl"
            ]
        );
    }

    #[test]
    fn total_cap_deletes_oldest_first_but_never_the_current_file() {
        let dir = tempfile::tempdir().unwrap();
        let clock = FakeClock::new(DEC_2);
        let limits = Limits {
            max_file_bytes: 10_000,
            max_total_bytes: 500,
            retention_days: 0,
        };
        let log = JsonLog::new(dir.path(), limits, &clock);
        for _ in 0..4 {
            log.write(&Event::new(EventId::DecoyAccess, "y".repeat(200)));
            clock.advance(DAY_MS);
        }
        log.write(&Event::new(EventId::DecoyAccess, "now"));
        let names = log.file_names();
        assert!(names.contains(&"poisav-2026-12-06.jsonl".to_string()));
        assert!(!names.contains(&"poisav-2026-12-02.jsonl".to_string()));
        let total: u64 = names
            .iter()
            .map(|n| std::fs::metadata(dir.path().join(n)).unwrap().len())
            .sum();
        assert!(total <= 500, "{total}");
    }

    #[test]
    fn other_files_are_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("notes.txt"), "keep").unwrap();
        std::fs::write(dir.path().join("poisav-2000-01-01.jsonl"), "old").unwrap();
        let clock = FakeClock::new(DEC_2);
        let log = JsonLog::new(dir.path(), Limits::default(), &clock);
        log.write(&Event::new(EventId::ServiceStarted, "x"));
        assert!(dir.path().join("notes.txt").exists());
        assert!(!dir.path().join("poisav-2000-01-01.jsonl").exists());
        assert_eq!(
            parse_name("poisav-2026-12-02.3.jsonl"),
            Some(("2026-12-02".into(), 3))
        );
        assert_eq!(parse_name("poisav-x.jsonl"), None);
    }
}

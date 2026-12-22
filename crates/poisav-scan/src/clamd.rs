//! Asks ClamAV's daemon, `clamd`, about files.
//!
//! ClamAV stays a separate program that the administrator installs. PoisAV sends it
//! the file's contents over a connection inside this computer (`127.0.0.1`), using
//! clamd's documented `INSTREAM` command.

use std::io::{BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::{Confidence, Engine, Finding, Sample};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// clamd's own limit on one scan is two minutes.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(130);
const CHUNK: usize = 64 * 1024;
/// Longest answer read.
const MAX_ANSWER: u64 = 4096;

/// Decides whether the program at the other end of a connection may be asked. Gets
/// this end's address, which identifies the connection.
pub type Check = Box<dyn Fn(SocketAddr) -> Result<(), String> + Send + Sync>;

/// A clamd on this computer.
pub struct Clamd {
    address: SocketAddr,
    check: Option<Check>,
}

impl Clamd {
    /// The clamd listening on `port`.
    pub fn new(port: u16) -> Self {
        Clamd {
            address: (Ipv4Addr::LOCALHOST, port).into(),
            check: None,
        }
    }

    /// Runs `check` on each connection before anything is sent. Any program can listen on a free port, and
    /// one posing as clamd could have harmless files quarantined.
    pub fn with_check(mut self, check: Check) -> Self {
        self.check = Some(check);
        self
    }

    /// clamd's version and the date of its database, such as
    /// `ClamAV 1.5.1/27850/Mon Dec 21 09:24:12 2026`.
    pub fn version(&self) -> Result<String, String> {
        let mut c = self.connect()?;
        c.write_all(b"zVERSION\0").map_err(|e| e.to_string())?;
        read_answer(&mut c)
    }

    fn connect(&self) -> Result<TcpStream, String> {
        let c = TcpStream::connect_timeout(&self.address, CONNECT_TIMEOUT)
            .map_err(|e| format!("clamd is not reachable on {}: {e}", self.address))?;
        c.set_read_timeout(Some(ANSWER_TIMEOUT))
            .and_then(|()| c.set_write_timeout(Some(ANSWER_TIMEOUT)))
            .map_err(|e| e.to_string())?;
        if let Some(check) = &self.check {
            check(c.local_addr().map_err(|e| e.to_string())?)?;
        }
        Ok(c)
    }
}

/// How many days old the database is, from what [`Clamd::version`] returned. `None` if
/// it doesn't say, or if the date is in the future.
pub fn database_age_days(version: &str, now: SystemTime) -> Option<u64> {
    // "Mon Dec 21 09:24:12 2026"
    let mut date = version.rsplit('/').next()?.split_whitespace().skip(1);
    let month = date.next()?;
    let months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    let month = months.find(month).filter(|i| i % 3 == 0)? as i64 / 3 + 1;
    let day: i64 = date.next()?.parse().ok()?;
    let year: i64 = date.nth(1)?.parse().ok()?;
    // Days since 1970 (Howard Hinnant's algorithm).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    let today = now.duration_since(UNIX_EPOCH).ok()?.as_secs() / 86_400;
    today.checked_sub(u64::try_from(days).ok()?)
}

fn read_answer(c: &mut TcpStream) -> Result<String, String> {
    let mut answer = Vec::new();
    for byte in BufReader::new(c).take(MAX_ANSWER).bytes() {
        match byte.map_err(|e| format!("no answer from clamd: {e}"))? {
            0 => return Ok(String::from_utf8_lossy(&answer).trim().to_string()),
            b => answer.push(b),
        }
    }
    Err("clamd's answer was cut off".into())
}

fn send(c: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    c.write_all(b"zINSTREAM\0")?;
    for chunk in data.chunks(CHUNK) {
        c.write_all(&(chunk.len() as u32).to_be_bytes())?;
        c.write_all(chunk)?;
    }
    c.write_all(&0u32.to_be_bytes())
}

impl Engine for Clamd {
    fn name(&self) -> &str {
        "ClamAV"
    }

    fn scan(&self, sample: &Sample<'_>) -> Result<Option<Finding>, String> {
        let mut c = self.connect()?;
        // clamd hangs up early when a file is over its limit, so a failed write may
        // still have an answer that says why.
        let sent = send(&mut c, sample.data);
        let answer = match (read_answer(&mut c), sent) {
            (Ok(a), _) => a,
            (Err(_), Err(e)) => return Err(format!("sending to clamd: {e}")),
            (Err(e), Ok(())) => return Err(e),
        };
        let result = answer.strip_prefix("stream: ").unwrap_or(&answer);
        if result == "OK" {
            return Ok(None);
        }
        let Some(name) = result.strip_suffix(" FOUND") else {
            return Err(format!("clamd said: {result}"));
        };
        // These two families are guesses about unwanted or odd files.
        let guess = ["PUA.", "Heuristics."].iter().any(|p| name.starts_with(p));
        Ok(Some(Finding {
            engine: self.name().into(),
            name: name.to_string(),
            confidence: if guess {
                Confidence::Suspicious
            } else {
                Confidence::Known
            },
            description: None,
        }))
    }
}

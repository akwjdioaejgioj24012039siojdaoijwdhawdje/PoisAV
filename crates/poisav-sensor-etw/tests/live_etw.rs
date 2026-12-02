//! Live tests against real ETW. They need administrator rights, so they are ignored
//! by default. Run them from an elevated terminal:
//!
//! ```text
//! cargo test -p poisav-sensor-etw --test live_etw -- --ignored --nocapture --test-threads=1
//! ```
#![cfg(windows)]

use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant, SystemTime};

use poisav_decoys::{DecoyManager, PlantOutcome, SyncGuard};
use poisav_sensor_etw::{
    AccessKind, DecoyAccess, DecoySet, EtwSource, Sensor, SensorOptions, VolumeMap,
};

/// ETW takes a moment after the session starts before events flow.
const WARM_UP: Duration = Duration::from_millis(1500);

fn plant(count: usize) -> (tempfile::TempDir, Vec<PathBuf>, DecoySet) {
    let dir = tempfile::tempdir().unwrap();
    let mut manager = DecoyManager::open(dir.path().join("registry.json"))
        .unwrap()
        .with_sync_guard(SyncGuard::default());
    let bait = dir.path().join("bait");
    std::fs::create_dir(&bait).unwrap();
    let PlantOutcome::Planted(records) = manager.plant(&bait, count).unwrap() else {
        panic!("planting was refused");
    };
    let paths: Vec<PathBuf> = records.iter().map(|r| r.path.clone()).collect();
    let set = DecoySet::from_paths(&paths);
    (dir, paths, set)
}

fn start(set: DecoySet) -> (Sensor<EtwSource>, Receiver<DecoyAccess>) {
    let options = SensorOptions {
        // This test process is the one touching the decoys.
        ignore_pids: vec![],
        ..Default::default()
    };
    Sensor::start(EtwSource::new(), set, VolumeMap::from_system(), options)
        .expect("start sensor (are you elevated?)")
}

#[test]
#[ignore = "needs administrator rights and a live ETW session"]
fn reading_a_decoy_is_reported_within_two_seconds() {
    let (_dir, paths, set) = plant(1);
    let (sensor, rx) = start(set);
    std::thread::sleep(WARM_UP);

    let started = Instant::now();
    let data = std::fs::read(&paths[0]).unwrap();
    assert!(!data.is_empty());

    let deadline = started + Duration::from_secs(2);
    let mut seen = None;
    while let Some(left) = deadline.checked_duration_since(Instant::now()) {
        match rx.recv_timeout(left) {
            Ok(a)
                if a.path == paths[0] && matches!(a.kind, AccessKind::Read | AccessKind::Open) =>
            {
                seen = Some((a, started.elapsed()));
                break;
            }
            Ok(_) => continue,
            Err(_) => break,
        }
    }
    sensor.stop();
    let (access, latency) = seen.expect("no Read/Open event for the decoy within 2 seconds");
    assert_eq!(access.pid, std::process::id());
    println!("decoy read reported as {:?} after {latency:?}", access.kind);
}

#[test]
#[ignore = "needs administrator rights and a live ETW session"]
fn throughput_and_latency() {
    const ROUNDS: usize = 2000;
    let (_dir, paths, set) = plant(5);
    let (sensor, rx) = start(set);
    std::thread::sleep(WARM_UP);

    // Receive on another thread while reading, so latency is measured as events
    // arrive rather than after the loop.
    let collector = std::thread::spawn(move || {
        let mut latencies = Vec::with_capacity(ROUNDS);
        let mut reads = 0usize;
        while let Ok(a) = rx.recv_timeout(Duration::from_secs(3)) {
            if a.kind == AccessKind::Read {
                reads += 1;
                if let Ok(lag) = SystemTime::now().duration_since(a.timestamp) {
                    latencies.push(lag);
                }
            }
            if reads == ROUNDS {
                break;
            }
        }
        (reads, latencies)
    });

    // Each round opens one decoy, reads it and closes it: one new FILE_OBJECT, so
    // the sensor should report exactly one Read per round.
    let started = Instant::now();
    for i in 0..ROUNDS {
        std::fs::read(&paths[i % paths.len()]).unwrap();
    }
    let read_time = started.elapsed();
    let (reads, mut latencies) = collector.join().unwrap();
    let total = started.elapsed();
    let lost = sensor.source().lost_events();
    println!(
        "ETW loss counters: {} events, {} real-time buffers",
        lost.events(),
        lost.realtime_buffers()
    );
    sensor.stop();

    latencies.sort();
    let pct = |p: f64| {
        latencies
            .get(((latencies.len() as f64 - 1.0) * p) as usize)
            .copied()
            .unwrap_or_default()
    };
    println!(
        "{ROUNDS} decoy reads in {read_time:?}; sensor reported {reads} Read events \
         ({:.1}% delivered), all received after {total:?}",
        reads as f64 * 100.0 / ROUNDS as f64
    );
    println!(
        "kernel-to-sensor latency: median {:?}, p95 {:?}, max {:?}",
        pct(0.5),
        pct(0.95),
        pct(1.0)
    );
    assert!(
        reads * 10 >= ROUNDS * 9,
        "fewer than 90% of reads were reported"
    );
}

/// A quiet machine is the worst case for delivery delay: a single event sits in a
/// half-empty buffer until something flushes it. This reads one decoy at a time,
/// with pauses, and reports how long each read took to arrive.
#[test]
#[ignore = "needs administrator rights and a live ETW session"]
fn lone_reads_arrive_quickly() {
    const READS: usize = 10;
    let (_dir, paths, set) = plant(1);
    let (sensor, rx) = start(set);
    std::thread::sleep(WARM_UP);

    let mut delays = Vec::with_capacity(READS);
    for _ in 0..READS {
        let started = Instant::now();
        std::fs::read(&paths[0]).unwrap();
        let got = loop {
            match rx.recv_timeout(Duration::from_secs(2)) {
                Ok(a) if a.kind == AccessKind::Read => break Some(started.elapsed()),
                Ok(_) => continue,
                Err(_) => break None,
            }
        };
        delays.push(got.expect("a lone read was not reported within 2 seconds"));
        // Pause so the next read starts against an idle session.
        std::thread::sleep(Duration::from_millis(350));
    }
    sensor.stop();

    let max = delays.iter().max().copied().unwrap_or_default();
    let mut sorted = delays.clone();
    sorted.sort();
    println!(
        "lone read delays: {delays:?}\nmedian {:?}, max {max:?}",
        sorted[READS / 2]
    );
}

//! `poisav watch`: print decoy accesses live.

use std::error::Error;
use std::path::Path;
use std::process::ExitCode;

#[cfg(windows)]
pub fn run(registry: &Path, opens: bool) -> Result<ExitCode, Box<dyn Error>> {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::RecvTimeoutError;
    use std::sync::Arc;
    use std::time::Duration;

    use poisav_decoys::Registry;
    use poisav_sensor_etw::{
        process_image_path, DecoySet, EtwSource, Sensor, SensorOptions, VolumeMap, SESSION_NAME,
    };

    let registry_data = Registry::load(registry)?;
    let decoys = DecoySet::from_registry(&registry_data);
    if decoys.is_empty() {
        eprintln!(
            "No decoys in {}. Plant some first with `poisav decoys plant`.",
            registry.display()
        );
        return Ok(ExitCode::from(1));
    }

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        ctrlc::set_handler(move || stop.store(true, Ordering::SeqCst))?;
    }

    let options = SensorOptions {
        report_opens: opens,
        ..Default::default()
    };
    let count = decoys.len();
    let (sensor, rx) = Sensor::start(EtwSource::new(), decoys, VolumeMap::from_system(), options)?;
    println!("Watching {count} decoys (ETW session {SESSION_NAME}). Press Ctrl+C to stop.");

    while !stop.load(Ordering::SeqCst) {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(access) => {
                let image = process_image_path(access.pid)
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "<exited or not visible>".to_string());
                println!(
                    "{}  {:<6}  pid {:<6} {}\n          {}",
                    format_utc(access.timestamp),
                    format!("{:?}", access.kind).to_uppercase(),
                    access.pid,
                    image,
                    access.path.display()
                );
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    let lost = sensor.source().lost_events();
    let (lost_events, lost_buffers) = (lost.events(), lost.realtime_buffers());
    sensor.stop();
    if lost_events + lost_buffers > 0 {
        println!(
            "Warning: ETW lost {lost_events} events and {lost_buffers} buffers while watching."
        );
    }
    println!("Stopped.");
    Ok(ExitCode::SUCCESS)
}

#[cfg(not(windows))]
pub fn run(_registry: &Path, _opens: bool) -> Result<ExitCode, Box<dyn Error>> {
    Err(Box::new(poisav_sensor_etw::SensorError::Unsupported))
}

/// `HH:MM:SS.mmm` in UTC, without pulling in a date library.
#[cfg_attr(not(windows), allow(dead_code))]
fn format_utc(t: std::time::SystemTime) -> String {
    let d = t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() % 86_400;
    format!(
        "{:02}:{:02}:{:02}.{:03}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60,
        d.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn formats_time_of_day() {
        let t = UNIX_EPOCH + Duration::from_millis(1_800_000_000_000 + 3_723_045);
        // 1_800_000_000 s is 08:00:00 UTC; plus 1 h 2 min 3.045 s.
        assert_eq!(format_utc(t), "09:02:03.045Z");
    }
}

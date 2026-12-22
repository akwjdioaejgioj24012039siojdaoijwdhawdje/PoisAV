//! The sensor: an event source plus a tracker, delivering `DecoyAccess` on a channel.

use std::sync::mpsc::{self, Receiver};

use crate::changes::{ChangeTracker, MassChange};
use crate::decoy_set::DecoySet;
use crate::error::Result;
use crate::event::{DecoyAccess, RawFileEvent};
use crate::paths::VolumeMap;
use crate::programs::{ProgramSeen, ProgramTracker};
use crate::tracker::{SensorOptions, Tracker};

/// Called for every raw event the source produces.
pub type RawHandler = Box<dyn FnMut(&RawFileEvent) + Send + 'static>;

/// Where raw file events come from. The real one is ETW; tests use a scripted one.
pub trait EventSource: Send {
    /// Starts delivering events to `handler`, usually from a background thread.
    fn start(&mut self, handler: RawHandler) -> Result<()>;
    /// Stops delivering events. Must be safe to call more than once.
    fn stop(&mut self);
}

/// Something the sensor noticed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SensorEvent {
    /// A process touched a decoy.
    Decoy(DecoyAccess),
    /// A process changed many documents.
    MassChange(MassChange),
    /// A program or script appeared, changed or was opened.
    Program(ProgramSeen),
}

/// What to look for besides decoy accesses.
#[derive(Debug, Default)]
pub struct Detectors {
    /// Processes that change many documents.
    pub changes: Option<ChangeTracker>,
    /// Programs and scripts to check.
    pub programs: Option<ProgramTracker>,
}

/// A running sensor. Dropping it stops the event source.
pub struct Sensor<S: EventSource> {
    source: S,
}

impl<S: EventSource> Sensor<S> {
    /// Starts `source` and returns the sensor and the channel decoy accesses arrive on.
    pub fn start(
        mut source: S,
        decoys: DecoySet,
        volumes: VolumeMap,
        options: SensorOptions,
    ) -> Result<(Self, Receiver<DecoyAccess>)> {
        let (tx, rx) = mpsc::channel();
        let mut tracker = Tracker::new(decoys, volumes, options);
        source.start(Box::new(move |event| {
            if let Some(access) = tracker.handle(event) {
                // If nobody is listening any more there is nothing useful to do.
                let _ = tx.send(access);
            }
        }))?;
        Ok((Sensor { source }, rx))
    }

    /// Like [`start`](Self::start), with more to look for.
    pub fn start_with(
        mut source: S,
        mut tracker: Tracker,
        mut detectors: Detectors,
    ) -> Result<(Self, Receiver<SensorEvent>)> {
        let (tx, rx) = mpsc::channel();
        source.start(Box::new(move |event| {
            if let Some(access) = tracker.handle(event) {
                let _ = tx.send(SensorEvent::Decoy(access));
            }
            if let Some(change) = detectors.changes.as_mut().and_then(|c| c.handle(event)) {
                let _ = tx.send(SensorEvent::MassChange(change));
            }
            if let Some(seen) = detectors.programs.as_mut().and_then(|p| p.handle(event)) {
                let _ = tx.send(SensorEvent::Program(seen));
            }
        }))?;
        Ok((Sensor { source }, rx))
    }

    /// The event source, for diagnostics such as loss counters.
    pub fn source(&self) -> &S {
        &self.source
    }

    /// Stops the sensor. Also happens on drop.
    pub fn stop(mut self) {
        self.source.stop();
    }
}

impl<S: EventSource> Drop for Sensor<S> {
    fn drop(&mut self) {
        self.source.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{AccessKind, EventHeader, RawKind};
    use std::time::SystemTime;

    /// Replays a fixed list of events synchronously when started.
    struct Scripted {
        events: Vec<RawFileEvent>,
        stopped: bool,
    }

    impl EventSource for Scripted {
        fn start(&mut self, mut handler: RawHandler) -> Result<()> {
            for e in &self.events {
                handler(e);
            }
            Ok(())
        }
        fn stop(&mut self) {
            self.stopped = true;
        }
    }

    #[test]
    fn scripted_source_produces_accesses() {
        let header = EventHeader {
            pid: 300,
            tid: 1,
            timestamp: SystemTime::now(),
        };
        let events = vec![
            RawFileEvent {
                header,
                kind: RawKind::Create {
                    file_object: 1,
                    file_name: r"\Device\HarddiskVolume2\bait\!logins.txt".into(),
                    create_options: 1 << 24,
                },
            },
            RawFileEvent {
                header,
                kind: RawKind::Read { file_object: 1 },
            },
            RawFileEvent {
                header,
                kind: RawKind::Close { file_object: 1 },
            },
        ];
        let (sensor, rx) = Sensor::start(
            Scripted {
                events,
                stopped: false,
            },
            DecoySet::from_paths([r"D:\bait\!logins.txt"]),
            VolumeMap::from_entries([(r"\Device\HarddiskVolume2", "D:")]),
            SensorOptions {
                ignore_pids: vec![],
                ..Default::default()
            },
        )
        .unwrap();
        let got: Vec<_> = rx.try_iter().collect();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].kind, AccessKind::Read);
        assert_eq!(got[0].pid, 300);
        sensor.stop();
    }
}

//! Real Windows Event Log tests.
//!
//! Writing works for any user: Windows accepts events for a source that
//! isn't registered (the Event Viewer then says the description can't be
//! found, but the text is still stored). Registering a source needs
//! administrator rights, so that test is `#[ignore]`d; run it from an
//! elevated prompt with
//!
//! ```text
//! cargo test -p poisav-service --test eventlog -- --ignored
//! ```

#![cfg(windows)]

use std::process::Command;

use poisav_service::events::{
    register_source, unregister_source, Event, EventId, EventLogSink, EventSink,
};

fn marker() -> String {
    format!(
        "poisav-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

/// The last few Application-log events from `source`, as XML.
fn recent(source: &str) -> String {
    let query = format!("*[System[Provider[@Name='{source}']]]");
    let out = Command::new("wevtutil")
        .args([
            "qe",
            "Application",
            &format!("/q:{query}"),
            "/f:xml",
            "/rd:true",
            "/c:5",
        ])
        .output()
        .expect("running wevtutil");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write_and_find(source: &str) {
    let mark = marker();
    let sink = EventLogSink::open(source).expect("opening the event source");
    sink.write(
        &Event::new(EventId::DecoyAccess, format!("Event Log test {mark}")).field("marker", &mark),
    );
    drop(sink);
    let xml = recent(source);
    assert!(xml.contains(&mark), "marker not found in:\n{xml}");
    assert!(xml.contains(">2000<"), "event id 2000 not found in:\n{xml}");
}

#[test]
fn writes_an_event_without_admin_rights() {
    write_and_find("PoisAV-Test");
}

#[test]
#[ignore = "needs administrator rights: registers an event source"]
fn registers_and_removes_an_event_source() {
    const SOURCE: &str = "PoisAV-RegistrationTest";
    register_source(SOURCE).expect("registering (run elevated)");
    write_and_find(SOURCE);
    unregister_source(SOURCE).expect("removing the source");
}

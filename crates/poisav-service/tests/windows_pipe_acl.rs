//! Real named pipes and real folder permissions, in user mode.
//!
//! The pipe tests use their own pipe names and the relaxed test DACL, so they
//! run without elevation. The ACL test only touches a temporary folder.

#![cfg(windows)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use poisav_service::acl::{dacl_sddl, harden_dir, set_dacl, SddlDacl};
use poisav_service::api::{Request, Response};
use poisav_service::pipe::{call, CallError, PipeServer, SERVICE_PIPE_SDDL, TEST_PIPE_SDDL};
use poisav_service::pipeline::Choice;
use serde_json::json;

fn unique_pipe(tag: &str) -> String {
    format!(
        r"\\.\pipe\PoisAV-test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

fn echo_server(name: &str, calls: Arc<AtomicUsize>) -> PipeServer {
    PipeServer::start(
        name,
        TEST_PIPE_SDDL,
        Arc::new(move |request| {
            calls.fetch_add(1, Ordering::SeqCst);
            match request {
                Request::Status => Response::ok(json!({ "pong": true })),
                Request::Decide { id, choice } => {
                    Response::ok(json!({ "id": id, "choice": choice }))
                }
                _ => Response::err("not in this test"),
            }
        }),
    )
    .unwrap()
}

#[test]
fn requests_round_trip_over_a_real_pipe() {
    let name = unique_pipe("roundtrip");
    let calls = Arc::new(AtomicUsize::new(0));
    let server = echo_server(&name, calls.clone());

    let r = call(&name, &Request::Status).unwrap();
    assert_eq!(r.into_result().unwrap(), json!({ "pong": true }));

    let r = call(
        &name,
        &Request::Decide {
            id: 7,
            choice: Choice::Resume,
        },
    )
    .unwrap();
    assert_eq!(
        r.into_result().unwrap(),
        json!({ "id": 7, "choice": "resume" })
    );

    let r = call(&name, &Request::QuarantineList).unwrap();
    assert_eq!(r.into_result().unwrap_err(), "not in this test");
    assert_eq!(calls.load(Ordering::SeqCst), 3);
    server.stop();

    // Once stopped, the pipe is gone.
    assert!(matches!(
        call(&name, &Request::Status),
        Err(CallError::NotRunning(_))
    ));
}

#[test]
fn many_clients_at_once() {
    let name = unique_pipe("parallel");
    let calls = Arc::new(AtomicUsize::new(0));
    let server = echo_server(&name, calls.clone());
    let threads: Vec<_> = (0..8)
        .map(|_| {
            let name = name.clone();
            std::thread::spawn(move || {
                for _ in 0..5 {
                    let r = call(&name, &Request::Status).unwrap();
                    assert!(r.ok);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(calls.load(Ordering::SeqCst), 40);
    server.stop();
}

#[test]
fn garbage_gets_an_error_answer_not_a_crash() {
    use std::io::{Read, Write};
    let name = unique_pipe("garbage");
    let server = echo_server(&name, Arc::new(AtomicUsize::new(0)));
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&name)
        .unwrap();
    f.write_all(b"{\"request\":\"format_disk\"}\n").unwrap();
    let mut answer = String::new();
    f.read_to_string(&mut answer).unwrap();
    let r: Response = serde_json::from_str(answer.trim()).unwrap();
    assert!(!r.ok);
    assert!(r.error.unwrap().contains("bad request"));
    // And the server still works.
    assert!(call(&name, &Request::Status).unwrap().ok);
    server.stop();
}

#[test]
fn a_second_server_cannot_take_over_the_name() {
    let name = unique_pipe("squat");
    let server = echo_server(&name, Arc::new(AtomicUsize::new(0)));
    let err = PipeServer::start(
        &name,
        TEST_PIPE_SDDL,
        Arc::new(|_| Response::err("impostor")),
    )
    .err()
    .expect("the name is taken");
    // ERROR_ACCESS_DENIED (first-instance flag) or ERROR_PIPE_BUSY.
    assert!(matches!(err.raw_os_error(), Some(5 | 231)), "{err}");
    assert!(call(&name, &Request::Status).unwrap().ok);
    server.stop();
}

#[test]
fn the_service_dacl_keeps_out_non_admins() {
    let name = unique_pipe("strict");
    let server = PipeServer::start(
        &name,
        SERVICE_PIPE_SDDL,
        Arc::new(|_| Response::ok(json!("admin"))),
    )
    .unwrap();
    let result = call(&name, &Request::Status);
    if poisav_sensor_etw::is_elevated() {
        assert!(result.unwrap().ok, "an elevated admin gets in");
    } else {
        assert!(
            matches!(result, Err(CallError::AccessDenied)),
            "a non-elevated user must be refused: {result:?}"
        );
    }
    drop(server);
}

#[test]
fn hardening_a_folder_leaves_only_system_and_administrators() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("PoisAV");
    let inside = data.join("Quarantine");
    std::fs::create_dir_all(&inside).unwrap();
    std::fs::write(inside.join("vault.key"), b"secret").unwrap();

    harden_dir(&data).unwrap();

    let top = SddlDacl::parse(&dacl_sddl(&data).unwrap()).unwrap();
    assert!(top.is_admin_only(), "{top:?}");
    assert!(top.flags.contains('P'), "protected: nothing inherited");
    // Existing contents now inherit the same two entries and nothing else.
    for path in [inside.clone(), inside.join("vault.key")] {
        let sddl = dacl_sddl(&path).unwrap();
        let d = SddlDacl::parse(&sddl).unwrap();
        assert!(!d.aces.is_empty(), "{sddl}");
        assert!(
            d.aces
                .iter()
                .all(|a| a.ends_with(";;;SY") || a.ends_with(";;;BA")),
            "{}: {sddl}",
            path.display()
        );
    }
    if !poisav_sensor_etw::is_elevated() {
        // An ordinary user can no longer read what's inside.
        let err = std::fs::read(inside.join("vault.key")).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
    }

    // Put permissions back so the temp folder can be deleted. As the owner we may
    // still change the DACL even though it no longer lists us.
    set_dacl(&data, "D:PAI(A;OICI;FA;;;WD)").unwrap();
    assert!(std::fs::read(inside.join("vault.key")).is_ok());
}

#[test]
fn only_an_admin_can_hand_the_folder_to_administrators() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("f"), b"x").unwrap();
    let result = poisav_service::acl::take_ownership(dir.path());
    if poisav_sensor_etw::is_elevated() {
        result.unwrap();
    } else {
        // ERROR_INVALID_OWNER (1307) or access denied: a user can't give a file
        // to the Administrators group.
        let err = result.unwrap_err();
        assert!(matches!(err.raw_os_error(), Some(1307 | 5)), "{err}");
    }
}

//! Real named pipes and real folder permissions, in user mode.
//!
//! The pipe tests use their own pipe names and the relaxed test DACL, so they
//! run without elevation. The ACL test only touches a temporary folder.

#![cfg(windows)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use poisav_service::acl::{
    config_trust_problem_at, dacl_sddl, entry_facts, harden_dir, prepare_data_dir, set_dacl,
    SddlDacl,
};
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

/// Makes `link` a directory junction to `target`. Junctions don't need admin.
fn junction(link: &std::path::Path, target: &std::path::Path) {
    let out = std::process::Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(link)
        .arg(target)
        .output()
        .unwrap();
    assert!(out.status.success(), "mklink /J failed: {out:?}");
}

#[test]
fn hardening_refuses_a_junction_at_the_top() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let before = dacl_sddl(&elsewhere).unwrap();
    let data = dir.path().join("PoisAV");
    junction(&data, &elsewhere);

    assert!(harden_dir(&data).is_err());
    assert_eq!(dacl_sddl(&elsewhere).unwrap(), before, "target untouched");
}

#[test]
fn hardening_refuses_a_junction_inside() {
    let dir = tempfile::tempdir().unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    let before = dacl_sddl(&elsewhere).unwrap();
    let data = dir.path().join("PoisAV");
    std::fs::create_dir(&data).unwrap();
    junction(&data.join("Quarantine"), &elsewhere);

    assert!(harden_dir(&data).is_err());
    assert_eq!(dacl_sddl(&elsewhere).unwrap(), before, "target untouched");
}

#[test]
fn hardening_resets_children_that_have_their_own_permissions() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("PoisAV");
    let sub = data.join("Quarantine");
    std::fs::create_dir_all(&sub).unwrap();
    let config = data.join("config.toml");
    std::fs::write(&config, b"watch_only = true").unwrap();
    std::fs::write(sub.join("vault.key"), b"secret").unwrap();
    // What a user would do before install: icacls /inheritance:r /grant Users:F.
    set_dacl(&config, "D:PAI(A;;FA;;;WD)").unwrap();
    set_dacl(&sub, "D:PAI(A;OICI;FA;;;WD)").unwrap();

    harden_dir(&data).unwrap();

    for path in [&config, &sub, &sub.join("vault.key")] {
        let sddl = dacl_sddl(path).unwrap();
        let d = SddlDacl::parse(&sddl).unwrap();
        assert!(!d.is_protected(), "{}: {sddl}", path.display());
        assert!(d.grants_only_admins(), "{}: {sddl}", path.display());
    }
    // Put permissions back so the temp folder can be deleted.
    set_dacl(&data, "D:PAI(A;OICI;FA;;;WD)").unwrap();
}

#[test]
fn facts_are_read_without_following_links() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("f");
    std::fs::write(&f, b"x").unwrap();
    let facts = entry_facts(&f).unwrap();
    assert!(facts.owner.is_some() && facts.dacl.is_some(), "{facts:?}");
    assert!(!facts.reparse);
    let link = dir.path().join("link");
    junction(&link, dir.path());
    assert!(entry_facts(&link).unwrap().reparse);
}

#[test]
fn config_in_an_open_folder_is_not_trusted() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, b"watch_only = true").unwrap();
    assert!(config_trust_problem_at(&config).is_some());
}

#[test]
fn a_folder_planted_before_install_is_moved_aside() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("PoisAV");
    std::fs::create_dir(&data).unwrap();
    let planted = data.join("config.toml");
    std::fs::write(&planted, b"watch_only = true").unwrap();
    set_dacl(&planted, "D:PAI(A;;FA;;;WD)").unwrap();

    let result = prepare_data_dir(&data);

    // The fresh folder is locked down and has none of the planted files.
    assert!(!planted.exists(), "{result:?}");
    let top = SddlDacl::parse(&dacl_sddl(&data).unwrap()).unwrap();
    assert!(top.is_admin_only(), "{top:?}");
    let asides: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("PoisAV.untrusted-")
        })
        .collect();
    assert_eq!(asides.len(), 1, "{asides:?}");
    assert!(asides[0].join("config.toml").exists(), "kept, not deleted");
    if poisav_sensor_etw::is_elevated() {
        assert!(result.unwrap().is_some());
    } else {
        // Only an admin can hand the new folder to Administrators.
        assert!(result.is_err());
    }
    set_dacl(&data, "D:PAI(A;OICI;FA;;;WD)").unwrap();
}

#[test]
#[ignore = "needs administrator rights"]
fn prepared_folder_is_owned_by_administrators_throughout() {
    assert!(poisav_sensor_etw::is_elevated(), "run this elevated");
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("PoisAV");
    std::fs::create_dir_all(data.join("Quarantine")).unwrap();
    std::fs::write(data.join("config.toml"), b"watch_only = true").unwrap();
    // Moved aside or not depends on who owns what an elevated prompt creates
    // (the "default owner" policy); either way the result must be the same.
    prepare_data_dir(&data).unwrap();
    std::fs::create_dir_all(data.join("Quarantine")).unwrap();
    std::fs::write(data.join("config.toml"), b"").unwrap();
    // Running it again keeps the folder and gives everything to Administrators.
    poisav_service::acl::take_ownership(&data).unwrap();
    assert_eq!(prepare_data_dir(&data).unwrap(), None);
    for p in [
        data.clone(),
        data.join("Quarantine"),
        data.join("config.toml"),
    ] {
        let facts = entry_facts(&p).unwrap();
        assert_eq!(facts.owner.as_deref(), Some("BA"), "{}", p.display());
    }
    assert_eq!(config_trust_problem_at(&data.join("config.toml")), None);
}

#[test]
fn the_service_ignores_a_config_others_could_have_written() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "watch_only = true\nlog_retention_days = 3\n").unwrap();

    let (c, warnings) = poisav_service::host::service_config(&config).unwrap();

    assert_eq!(c.watch_only, Some(false), "protection on, never watch-only");
    let defaults = poisav_service::config::Config::defaults(dir.path());
    assert_eq!(c.log_retention_days, defaults.log_retention_days);
    assert_eq!(c.data_dir, defaults.data_dir);
    assert!(
        warnings.iter().any(|w| w.contains("Ignored")),
        "{warnings:?}"
    );
}

/// Elevated only: as a non-admin, ownership can't change anyway.
#[test]
#[ignore = "needs administrator rights"]
fn a_service_start_does_not_make_an_ignored_config_trusted() {
    assert!(poisav_sensor_etw::is_elevated(), "run this elevated");
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("PoisAV");
    std::fs::create_dir(&data).unwrap();
    let config = data.join("config.toml");
    std::fs::write(&config, "watch_only = true\n").unwrap();
    assert!(config_trust_problem_at(&config).is_some());

    // What the service does at every start.
    poisav_service::host::lock_down_data_dir(&data).unwrap_err();

    // Still not trusted on the next start: handing everything to
    // Administrators would have hidden who wrote it.
    assert!(config_trust_problem_at(&config).is_some());
    set_dacl(&data, "D:PAI(A;OICI;FA;;;WD)").unwrap();
}

//! Installing, removing, starting and stopping the service through the Service
//! Control Manager. All of this needs an elevated (administrator) prompt.

#![cfg(windows)]

use std::ffi::OsString;
use std::path::Path;
use std::time::{Duration, Instant};

use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceErrorControl, ServiceFailureActions,
    ServiceFailureResetPeriod, ServiceInfo, ServiceStartType, ServiceState, ServiceType,
};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

use crate::{SERVICE_DESCRIPTION, SERVICE_DISPLAY_NAME, SERVICE_NAME};

const ERROR_ACCESS_DENIED: i32 = 5;
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
const ERROR_SERVICE_EXISTS: i32 = 1073;
const ERROR_SERVICE_ALREADY_RUNNING: i32 = 1056;
const ERROR_SERVICE_NOT_ACTIVE: i32 = 1062;

/// Turns SCM errors into plain messages.
fn explain(e: windows_service::Error, what: &str) -> String {
    let code = match &e {
        windows_service::Error::Winapi(io) => io.raw_os_error(),
        _ => None,
    };
    match code {
        Some(ERROR_ACCESS_DENIED) => format!(
            "{what}: access denied. Run this from an elevated prompt (right-click the terminal, \"Run as administrator\")."
        ),
        Some(ERROR_SERVICE_DOES_NOT_EXIST) => {
            format!("{what}: the PoisAV service isn't installed")
        }
        Some(ERROR_SERVICE_EXISTS) => format!("{what}: the PoisAV service is already installed"),
        Some(ERROR_SERVICE_ALREADY_RUNNING) => format!("{what}: the service is already running"),
        Some(ERROR_SERVICE_NOT_ACTIVE) => format!("{what}: the service isn't running"),
        _ => format!("{what}: {e}"),
    }
}

/// For a step after the service was created. Creating it already needed
/// administrator rights, so "access denied" here is not about elevation: say
/// which step failed and what Windows answered.
fn step_failed(e: windows_service::Error, what: &str) -> String {
    match &e {
        windows_service::Error::Winapi(io) => match io.raw_os_error() {
            Some(code) => format!("{what} failed: Windows error {code}: {io}"),
            None => format!("{what} failed: {io}"),
        },
        _ => format!("{what} failed: {e}"),
    }
}

/// The message shown when a command needs elevation and doesn't have it.
pub const NOT_ELEVATED: &str = "This needs administrator rights. Open an elevated prompt (right-click the terminal, \"Run as administrator\") and run it again.";

/// What the SCM is told about PoisAV. Kept separate so it can be checked in
/// tests without installing anything.
pub fn service_info(executable: &Path) -> ServiceInfo {
    ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: executable.to_path_buf(),
        launch_arguments: vec![],
        dependencies: vec![],
        // None = LocalSystem.
        account_name: None,
        account_password: None,
    }
}

/// Restart after 5 s, again after 30 s, then every minute; forget failures after
/// a day without one.
pub fn failure_actions() -> ServiceFailureActions {
    let restart = |secs| ServiceAction {
        action_type: ServiceActionType::Restart,
        delay: Duration::from_secs(secs),
    };
    ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(24 * 60 * 60)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![restart(5), restart(30), restart(60)]),
    }
}

/// The rights `install` asks for on the new service's handle. Setting restart
/// recovery actions (`SC_ACTION_RESTART`) needs `SERVICE_START` as well as
/// `SERVICE_CHANGE_CONFIG`; without it Windows refuses with "access denied".
pub fn install_access() -> ServiceAccess {
    ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS
}

/// Registers the service: LocalSystem, automatic (delayed) start, restart on
/// failure. Doesn't start it.
pub fn install(executable: &Path) -> Result<(), String> {
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| explain(e, "connecting to the Service Control Manager"))?;
    let service = manager
        .create_service(&service_info(executable), install_access())
        .map_err(|e| explain(e, "installing the service"))?;
    service
        .set_description(SERVICE_DESCRIPTION)
        .map_err(|e| step_failed(e, "setting the description"))?;
    service
        .set_delayed_auto_start(true)
        .map_err(|e| step_failed(e, "setting delayed start"))?;
    service
        .update_failure_actions(failure_actions())
        .map_err(|e| step_failed(e, "setting recovery actions"))?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| step_failed(e, "setting recovery actions for non-crash failures"))?;
    Ok(())
}

/// Points an installed service at `executable` and reapplies every setting
/// [`install`] makes (used on repair and upgrade).
pub fn update(executable: &Path) -> Result<(), String> {
    let service = open(install_access(), "updating the service")?;
    service
        .change_config(&service_info(executable))
        .map_err(|e| step_failed(e, "updating the service"))?;
    service
        .set_description(SERVICE_DESCRIPTION)
        .map_err(|e| step_failed(e, "setting the description"))?;
    service
        .set_delayed_auto_start(true)
        .map_err(|e| step_failed(e, "setting delayed start"))?;
    service
        .update_failure_actions(failure_actions())
        .map_err(|e| step_failed(e, "setting recovery actions"))?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| step_failed(e, "setting recovery actions for non-crash failures"))
}

fn open(access: ServiceAccess, what: &str) -> Result<windows_service::service::Service, String> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| explain(e, "connecting to the Service Control Manager"))?;
    manager
        .open_service(SERVICE_NAME, access)
        .map_err(|e| explain(e, what))
}

fn wait_for(
    service: &windows_service::service::Service,
    state: ServiceState,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let now = service
            .query_status()
            .map_err(|e| explain(e, "querying the service"))?
            .current_state;
        if now == state {
            return Ok(());
        }
        if Instant::now() > deadline {
            return Err(format!(
                "the service is {now:?} after {} s, not {state:?}",
                timeout.as_secs()
            ));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Starts the service and waits until it is running.
pub fn start() -> Result<(), String> {
    let service = open(
        ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        "starting the service",
    )?;
    service
        .start::<&str>(&[])
        .map_err(|e| explain(e, "starting the service"))?;
    wait_for(&service, ServiceState::Running, Duration::from_secs(30))
}

/// Starts the service unless it is already running.
pub fn ensure_running() -> Result<(), String> {
    if query()? == Some(ServiceState::Running) {
        return Ok(());
    }
    start()
}

/// Stops the service and waits until it has stopped.
pub fn stop() -> Result<(), String> {
    let service = open(
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS,
        "stopping the service",
    )?;
    service
        .stop()
        .map_err(|e| explain(e, "stopping the service"))?;
    wait_for(&service, ServiceState::Stopped, Duration::from_secs(30))
}

/// Stops the service if it runs, then removes it. The data folder is kept.
pub fn uninstall() -> Result<(), String> {
    let service = open(
        ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
        "removing the service",
    )?;
    let state = service
        .query_status()
        .map_err(|e| explain(e, "querying the service"))?
        .current_state;
    if state != ServiceState::Stopped {
        service
            .stop()
            .map_err(|e| explain(e, "stopping the service"))?;
        wait_for(&service, ServiceState::Stopped, Duration::from_secs(30))?;
    }
    service
        .delete()
        .map_err(|e| explain(e, "removing the service"))
}

/// The service's state, or `None` if it isn't installed. Needs no elevation.
pub fn query() -> Result<Option<ServiceState>, String> {
    match open(ServiceAccess::QUERY_STATUS, "querying the service") {
        Ok(s) => s
            .query_status()
            .map(|st| Some(st.current_state))
            .map_err(|e| explain(e, "querying the service")),
        Err(e) if e.contains("isn't installed") => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_is_localsystem_autostart() {
        let info = service_info(Path::new(r"C:\Program Files\PoisAV\poisav-service.exe"));
        assert_eq!(info.name, "PoisAV");
        assert_eq!(info.display_name, "PoisAV");
        assert_eq!(info.account_name, None, "None means LocalSystem");
        assert_eq!(info.start_type, ServiceStartType::AutoStart);
        assert_eq!(info.service_type, ServiceType::OWN_PROCESS);
        assert!(info.launch_arguments.is_empty());
    }

    #[test]
    fn recovery_restarts_and_never_reboots() {
        let a = failure_actions();
        let actions = a.actions.unwrap();
        assert_eq!(actions.len(), 3);
        assert!(actions
            .iter()
            .all(|x| x.action_type == ServiceActionType::Restart));
        assert_eq!(actions[0].delay, Duration::from_secs(5));
        assert_eq!(
            a.reset_period,
            ServiceFailureResetPeriod::After(Duration::from_secs(86_400))
        );
    }

    #[test]
    fn install_asks_for_the_rights_its_steps_need() {
        let access = install_access();
        // Restart recovery actions need START as well as CHANGE_CONFIG.
        assert!(access.contains(ServiceAccess::CHANGE_CONFIG | ServiceAccess::START));
        assert!(access.contains(ServiceAccess::QUERY_STATUS));
        assert!(failure_actions()
            .actions
            .unwrap()
            .iter()
            .any(|a| a.action_type == ServiceActionType::Restart));
    }

    #[test]
    fn a_failed_step_after_creating_does_not_blame_elevation() {
        let denied =
            windows_service::Error::Winapi(std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED));
        let msg = step_failed(denied, "setting recovery actions");
        assert!(
            msg.starts_with("setting recovery actions failed: Windows error 5"),
            "{msg}"
        );
        assert!(!msg.contains("elevated"), "{msg}");
        // Connecting and creating still give the elevation hint.
        let denied =
            windows_service::Error::Winapi(std::io::Error::from_raw_os_error(ERROR_ACCESS_DENIED));
        assert!(explain(denied, "installing the service").contains("elevated"));
    }

    #[test]
    fn query_works_without_elevation() {
        // Installed or not, asking must not fail for lack of rights.
        query().unwrap();
    }
}

//! The real Windows calls: process control, evidence sources and autostart
//! locations.

use std::ffi::c_void;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use windows::core::{Interface, BSTR, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, FILETIME, HANDLE, NTSTATUS, WAIT_TIMEOUT,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, TokenUser, SID_NAME_USE, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, IPersistFile, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED, STGM_READ,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
    RegSetValueExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ,
    KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_SAM_FLAGS, REG_VALUE_TYPE,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskFolder, ITaskService, TaskScheduler, TASK_ACTION_EXEC, TASK_CREATE_OR_UPDATE,
    TASK_ENUM_HIDDEN, TASK_LOGON_NONE,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, TerminateProcess,
    WaitForSingleObject, PROCESS_ACCESS_RIGHTS, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE,
};
use windows::Win32::System::Variant::VARIANT;
use windows::Win32::UI::Shell::{IShellLinkW, ShellLink};

use crate::autostart::{AutostartEntry, AutostartLocation, AutostartStore, Hive, Undo};
use crate::os::{OsError, ProcessEntry, ProcessOps, TcpConnection};

windows::core::link!("ntdll.dll" "system" fn NtSuspendProcess(process: HANDLE) -> NTSTATUS);
windows::core::link!("ntdll.dll" "system" fn NtResumeProcess(process: HANDLE) -> NTSTATUS);
windows::core::link!("ntdll.dll" "system" fn NtQueryInformationProcess(
    process: HANDLE,
    class: u32,
    info: *mut c_void,
    len: u32,
    ret: *mut u32
) -> NTSTATUS);

/// `ProcessCommandLineInformation`, Windows 8.1 and later.
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;
const E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;
const E_INVALIDARG_WIN32: i32 = 0x8007_0057_u32 as i32;

/// Closes a handle when dropped.
struct Owned(HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle came from a successful Open*/Create* call and is closed once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> Result<Owned, OsError> {
    // SAFETY: plain call; the handle is owned by the returned guard.
    match unsafe { OpenProcess(access, false, pid) } {
        Ok(h) => Ok(Owned(h)),
        Err(e) if e.code().0 == E_ACCESSDENIED => Err(OsError::AccessDenied(pid)),
        Err(e) if e.code().0 == E_INVALIDARG_WIN32 => Err(OsError::Gone(pid)),
        Err(e) => Err(OsError::Other(format!("opening process {pid}: {e}"))),
    }
}

fn nt(status: NTSTATUS, pid: u32, what: &str) -> Result<(), OsError> {
    const STATUS_ACCESS_DENIED: i32 = 0xC000_0022_u32 as i32;
    const STATUS_PROCESS_IS_TERMINATING: i32 = 0xC000_010A_u32 as i32;
    match status.0 {
        s if s >= 0 => Ok(()),
        STATUS_ACCESS_DENIED => Err(OsError::AccessDenied(pid)),
        STATUS_PROCESS_IS_TERMINATING => Err(OsError::Gone(pid)),
        s => Err(OsError::Other(format!(
            "{what} process {pid} failed: NTSTATUS {:#010X}",
            s as u32
        ))),
    }
}

fn filetime(ft: FILETIME) -> u64 {
    (u64::from(ft.dwHighDateTime) << 32) | u64::from(ft.dwLowDateTime)
}

fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Process control and evidence through the Windows API. No admin rights are
/// needed for the current user's own processes.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsOps;

impl WindowsOps {
    /// Total CPU time (user + kernel) the process has used so far. A suspended
    /// process stops accumulating it.
    pub fn cpu_time(&self, pid: u32) -> Option<Duration> {
        let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
        let (mut c, mut e, mut k, mut u) = Default::default();
        // SAFETY: valid handle and out-pointers.
        unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) }.ok()?;
        Some(Duration::from_nanos((filetime(k) + filetime(u)) * 100))
    }
}

impl ProcessOps for WindowsOps {
    fn processes(&self) -> Vec<ProcessEntry> {
        let mut out = Vec::new();
        // SAFETY: snapshot handle is owned; PROCESSENTRY32W is sized before use.
        unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return out;
            };
            let snap = Owned(snap);
            let mut e = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut ok = Process32FirstW(snap.0, &mut e).is_ok();
            while ok {
                out.push(ProcessEntry {
                    pid: e.th32ProcessID,
                    parent_pid: e.th32ParentProcessID,
                    name: wide_to_string(&e.szExeFile),
                });
                ok = Process32NextW(snap.0, &mut e).is_ok();
            }
        }
        out
    }

    fn creation_time(&self, pid: u32) -> Option<u64> {
        let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
        let (mut c, mut e, mut k, mut u) = Default::default();
        // SAFETY: valid handle and out-pointers.
        unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) }.ok()?;
        Some(filetime(c))
    }

    fn image_path(&self, pid: u32) -> Option<PathBuf> {
        let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
        let mut buf = vec![0u16; 32_768];
        let mut len = buf.len() as u32;
        // SAFETY: buffer and length match.
        unsafe {
            QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
        }
        .ok()?;
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    }

    fn suspend(&self, pid: u32) -> Result<(), OsError> {
        let h = open(pid, PROCESS_SUSPEND_RESUME)?;
        // SAFETY: valid handle with PROCESS_SUSPEND_RESUME.
        nt(unsafe { NtSuspendProcess(h.0) }, pid, "suspending")
    }

    fn resume(&self, pid: u32) -> Result<(), OsError> {
        let h = open(pid, PROCESS_SUSPEND_RESUME)?;
        // SAFETY: valid handle with PROCESS_SUSPEND_RESUME.
        nt(unsafe { NtResumeProcess(h.0) }, pid, "resuming")
    }

    fn terminate(&self, pid: u32) -> Result<(), OsError> {
        let h = open(pid, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE)?;
        // SAFETY: valid handle with PROCESS_TERMINATE.
        unsafe { TerminateProcess(h.0, 1) }.map_err(|e| {
            if e.code().0 == E_ACCESSDENIED {
                OsError::AccessDenied(pid)
            } else {
                OsError::Other(format!("terminating process {pid}: {e}"))
            }
        })?;
        // SAFETY: valid handle with SYNCHRONIZE.
        unsafe { WaitForSingleObject(h.0, 5_000) };
        Ok(())
    }

    fn is_running(&self, pid: u32) -> bool {
        match open(pid, PROCESS_SYNCHRONIZE) {
            // SAFETY: valid handle with SYNCHRONIZE.
            Ok(h) => (unsafe { WaitForSingleObject(h.0, 0) }) == WAIT_TIMEOUT,
            Err(OsError::Gone(_)) => false,
            Err(_) => true,
        }
    }

    fn command_line(&self, pid: u32) -> Option<String> {
        let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
        let mut needed = 0u32;
        // SAFETY: first call only asks for the size; it fails by design.
        let _ = unsafe {
            NtQueryInformationProcess(
                h.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                std::ptr::null_mut(),
                0,
                &mut needed,
            )
        };
        if needed == 0 {
            return None;
        }
        // u64s keep the UNICODE_STRING header aligned.
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: buffer is `needed` bytes or more.
        let status = unsafe {
            NtQueryInformationProcess(
                h.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                &mut needed,
            )
        };
        if status.0 < 0 {
            return None;
        }
        #[repr(C)]
        struct UnicodeString {
            length: u16,
            maximum_length: u16,
            buffer: *const u16,
        }
        // SAFETY: the kernel filled a UNICODE_STRING whose buffer points inside `buf`.
        unsafe {
            let us = &*(buf.as_ptr() as *const UnicodeString);
            if us.buffer.is_null() {
                return None;
            }
            let chars = std::slice::from_raw_parts(us.buffer, us.length as usize / 2);
            Some(String::from_utf16_lossy(chars))
        }
    }

    fn user(&self, pid: u32) -> Option<String> {
        let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION).ok()?;
        // SAFETY: token handle owned; buffers sized from the first call.
        unsafe {
            let mut token = HANDLE::default();
            OpenProcessToken(h.0, TOKEN_QUERY, &mut token).ok()?;
            let token = Owned(token);
            let mut len = 0u32;
            let _ = GetTokenInformation(token.0, TokenUser, None, 0, &mut len);
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            GetTokenInformation(
                token.0,
                TokenUser,
                Some(buf.as_mut_ptr().cast()),
                len,
                &mut len,
            )
            .ok()?;
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut name = [0u16; 256];
            let mut domain = [0u16; 256];
            let (mut nl, mut dl) = (name.len() as u32, domain.len() as u32);
            let mut kind = SID_NAME_USE::default();
            LookupAccountSidW(
                PCWSTR::null(),
                user.User.Sid,
                Some(PWSTR(name.as_mut_ptr())),
                &mut nl,
                Some(PWSTR(domain.as_mut_ptr())),
                &mut dl,
                &mut kind,
            )
            .ok()?;
            let (n, d) = (wide_to_string(&name), wide_to_string(&domain));
            Some(if d.is_empty() { n } else { format!(r"{d}\{n}") })
        }
    }

    fn session_id(&self, pid: u32) -> Option<u32> {
        let mut s = 0u32;
        // SAFETY: plain call with an out-pointer.
        unsafe { ProcessIdToSessionId(pid, &mut s) }.ok()?;
        Some(s)
    }

    fn tcp_connections(&self, pid: u32) -> Vec<TcpConnection> {
        let mut out = Vec::new();
        for row in tcp_table::<MIB_TCPROW_OWNER_PID>(2) {
            if row.dwOwningPid == pid {
                out.push(TcpConnection {
                    local: format!(
                        "{}:{}",
                        Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()),
                        port(row.dwLocalPort)
                    ),
                    remote: format!(
                        "{}:{}",
                        Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()),
                        port(row.dwRemotePort)
                    ),
                    state: tcp_state(row.dwState),
                });
            }
        }
        for row in tcp_table::<MIB_TCP6ROW_OWNER_PID>(23) {
            if row.dwOwningPid == pid {
                out.push(TcpConnection {
                    local: format!(
                        "[{}]:{}",
                        Ipv6Addr::from(row.ucLocalAddr),
                        port(row.dwLocalPort)
                    ),
                    remote: format!(
                        "[{}]:{}",
                        Ipv6Addr::from(row.ucRemoteAddr),
                        port(row.dwRemotePort)
                    ),
                    state: tcp_state(row.dwState),
                });
            }
        }
        out
    }
}

fn port(p: u32) -> u16 {
    u16::from_be(p as u16)
}

fn tcp_state(s: u32) -> String {
    match s {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
    .to_string()
}

/// Rows of the owner-pid TCP table for one address family (2 = IPv4, 23 = IPv6).
/// Both row types are plain `u32`/byte structs following a `u32` count.
fn tcp_table<Row: Copy>(family: u32) -> Vec<Row> {
    let mut size = 0u32;
    for _ in 0..3 {
        let mut buf = vec![0u32; (size as usize).div_ceil(4).max(1)];
        // SAFETY: buffer is at least `size` bytes.
        let rc = unsafe {
            GetExtendedTcpTable(
                Some(buf.as_mut_ptr().cast()),
                &mut size,
                false,
                family,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if rc == ERROR_INSUFFICIENT_BUFFER.0 {
            continue;
        }
        if rc != 0 {
            return vec![];
        }
        let count = buf[0] as usize;
        let rows = buf[1..].as_ptr() as *const Row;
        let max = (buf.len() * 4 - 4) / std::mem::size_of::<Row>();
        // SAFETY: the table holds `count` rows right after the count field.
        return (0..count.min(max))
            .map(|i| unsafe { std::ptr::read_unaligned(rows.add(i)) })
            .collect();
    }
    vec![]
}

// ---------------------------------------------------------------------------
// Autostarts
// ---------------------------------------------------------------------------

const RUN_KEYS: &[&str] = &[
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
];
const SERVICES_KEY: &str = r"SYSTEM\CurrentControlSet\Services";
const SERVICE_DISABLED: u32 = 4;

/// Autostart locations on Windows: Run and RunOnce keys (HKCU, and both views of
/// HKLM), the per-user and all-users Startup folders, scheduled tasks and
/// services.
#[derive(Debug, Clone)]
pub struct WindowsAutostarts {
    /// Where removed Startup-folder files are moved, so they can be put back.
    pub undo_dir: PathBuf,
}

impl WindowsAutostarts {
    /// Uses `undo_dir` for moved Startup files.
    pub fn new(undo_dir: impl Into<PathBuf>) -> Self {
        WindowsAutostarts {
            undo_dir: undo_dir.into(),
        }
    }

    fn startup_dirs() -> Vec<PathBuf> {
        let mut dirs = Vec::new();
        if let Ok(appdata) = std::env::var("APPDATA") {
            dirs.push(Path::new(&appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup"));
        }
        if let Ok(pd) = std::env::var("ProgramData") {
            dirs.push(Path::new(&pd).join(r"Microsoft\Windows\Start Menu\Programs\StartUp"));
        }
        dirs
    }
}

fn root(hive: Hive) -> HKEY {
    match hive {
        Hive::CurrentUser => HKEY_CURRENT_USER,
        Hive::LocalMachine => HKEY_LOCAL_MACHINE,
    }
}

fn view(wow64_32: bool) -> REG_SAM_FLAGS {
    if wow64_32 {
        KEY_WOW64_32KEY
    } else {
        KEY_WOW64_64KEY
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: opened by RegOpenKeyExW, closed once.
        unsafe {
            let _ = RegCloseKey(self.0);
        }
    }
}

fn open_key(hive: HKEY, path: &str, access: REG_SAM_FLAGS) -> Result<Key, String> {
    let mut key = HKEY::default();
    // SAFETY: out-pointer is valid.
    let rc = unsafe { RegOpenKeyExW(hive, &HSTRING::from(path), None, access, &mut key) };
    if rc == ERROR_SUCCESS {
        Ok(Key(key))
    } else {
        Err(win32_message(rc.0))
    }
}

fn win32_message(code: u32) -> String {
    match code {
        5 => "access denied (needs administrator rights)".into(),
        2 => "not found".into(),
        c => format!("Windows error {c}"),
    }
}

/// `(name, type, data)` for every value of a key.
fn values(key: &Key) -> Vec<(String, u32, Vec<u8>)> {
    let mut out = Vec::new();
    for i in 0.. {
        let mut name = vec![0u16; 16_384];
        let mut name_len = name.len() as u32;
        let mut data = vec![0u8; 64 * 1024];
        let mut data_len = data.len() as u32;
        let mut kind = 0u32;
        // SAFETY: buffers and lengths match.
        let rc = unsafe {
            RegEnumValueW(
                key.0,
                i,
                Some(PWSTR(name.as_mut_ptr())),
                &mut name_len,
                None,
                Some(&mut kind),
                Some(data.as_mut_ptr()),
                Some(&mut data_len),
            )
        };
        if rc == ERROR_SUCCESS {
            data.truncate(data_len as usize);
            out.push((
                String::from_utf16_lossy(&name[..name_len as usize]),
                kind,
                data,
            ));
        } else if rc.0 == 234 {
            // ERROR_MORE_DATA: value larger than 64 KB; not a plausible command.
            continue;
        } else {
            break;
        }
    }
    out
}

fn reg_string(kind: u32, data: &[u8]) -> Option<String> {
    // REG_SZ = 1, REG_EXPAND_SZ = 2.
    if kind != 1 && kind != 2 {
        return None;
    }
    let wide: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    Some(wide_to_string(&wide))
}

fn query_value(key: &Key, name: &str) -> Option<(u32, Vec<u8>)> {
    let mut data = vec![0u8; 64 * 1024];
    let mut len = data.len() as u32;
    let mut kind = REG_VALUE_TYPE::default();
    // SAFETY: buffer and length match.
    let rc = unsafe {
        RegQueryValueExW(
            key.0,
            &HSTRING::from(name),
            None,
            Some(&mut kind),
            Some(data.as_mut_ptr()),
            Some(&mut len),
        )
    };
    (rc == ERROR_SUCCESS).then(|| {
        data.truncate(len as usize);
        (kind.0, data)
    })
}

/// Initialises COM for this thread and undoes it on drop.
struct Com(bool);

impl Com {
    fn init() -> Self {
        // SAFETY: plain call; balanced by CoUninitialize on success.
        Com(unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.is_ok())
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: balances a successful CoInitializeEx on this thread.
            unsafe { CoUninitialize() };
        }
    }
}

fn shortcut_target(path: &Path) -> Option<String> {
    // SAFETY: COM calls on interfaces we own.
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER).ok()?;
        let file: IPersistFile = link.cast().ok()?;
        file.Load(&HSTRING::from(path.as_os_str()), STGM_READ)
            .ok()?;
        let mut buf = [0u16; 1024];
        link.GetPath(&mut buf, std::ptr::null_mut(), 0).ok()?;
        let target = wide_to_string(&buf);
        (!target.is_empty()).then_some(target)
    }
}

fn task_service() -> Option<ITaskService> {
    // SAFETY: COM calls on interfaces we own.
    unsafe {
        let service: ITaskService =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).ok()?;
        let empty = VARIANT::default();
        service.Connect(&empty, &empty, &empty, &empty).ok()?;
        Some(service)
    }
}

fn collect_tasks(folder: &ITaskFolder, out: &mut Vec<AutostartEntry>) {
    // SAFETY: COM calls on interfaces we own; collections are 1-based.
    unsafe {
        if let Ok(tasks) = folder.GetTasks(TASK_ENUM_HIDDEN.0) {
            let n = tasks.Count().unwrap_or(0);
            for i in 1..=n {
                let Ok(task) = tasks.get_Item(&VARIANT::from(i)) else {
                    continue;
                };
                let Ok(path) = task.Path() else { continue };
                let Ok(actions) = task.Definition().and_then(|d| d.Actions()) else {
                    continue;
                };
                let mut count = 0;
                let _ = actions.Count(&mut count);
                for a in 1..=count {
                    let Ok(action) = actions.get_Item(a) else {
                        continue;
                    };
                    let mut kind = Default::default();
                    if action.Type(&mut kind).is_err() || kind != TASK_ACTION_EXEC {
                        continue;
                    }
                    let Ok(exec) = action.cast::<IExecAction>() else {
                        continue;
                    };
                    let mut program = BSTR::new();
                    if exec.Path(&mut program).is_err() {
                        continue;
                    }
                    let program = program.to_string();
                    let command = if program.trim_start().starts_with('"') {
                        program
                    } else {
                        format!("\"{}\"", program.trim())
                    };
                    out.push(AutostartEntry {
                        location: AutostartLocation::ScheduledTask {
                            path: path.to_string(),
                        },
                        command,
                    });
                }
            }
        }
        if let Ok(folders) = folder.GetFolders(0) {
            let n = folders.Count().unwrap_or(0);
            for i in 1..=n {
                if let Ok(sub) = folders.get_Item(&VARIANT::from(i)) {
                    collect_tasks(&sub, out);
                }
            }
        }
    }
}

fn split_task_path(path: &str) -> (String, String) {
    match path.rfind('\\') {
        Some(0) | None => (r"\".into(), path.trim_start_matches('\\').into()),
        Some(i) => (path[..i].into(), path[i + 1..].into()),
    }
}

impl AutostartStore for WindowsAutostarts {
    fn entries(&self) -> Vec<AutostartEntry> {
        let mut out = Vec::new();

        let hives = [
            (Hive::CurrentUser, false),
            (Hive::LocalMachine, false),
            (Hive::LocalMachine, true),
        ];
        for (hive, wow) in hives {
            for key_path in RUN_KEYS {
                let Ok(key) = open_key(root(hive), key_path, KEY_READ | view(wow)) else {
                    continue;
                };
                for (name, kind, data) in values(&key) {
                    if let Some(command) = reg_string(kind, &data) {
                        out.push(AutostartEntry {
                            location: AutostartLocation::RegistryValue {
                                hive,
                                wow64_32: wow,
                                key: (*key_path).to_string(),
                                value: name,
                            },
                            command,
                        });
                    }
                }
            }
        }

        let _com = Com::init();
        for dir in Self::startup_dirs() {
            let Ok(read) = std::fs::read_dir(&dir) else {
                continue;
            };
            for f in read.flatten() {
                let path = f.path();
                if !path.is_file() {
                    continue;
                }
                let is_link = path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("lnk"));
                let target = if is_link {
                    shortcut_target(&path)
                } else {
                    Some(path.to_string_lossy().into_owned())
                };
                if let Some(t) = target {
                    out.push(AutostartEntry {
                        location: AutostartLocation::StartupFile { path },
                        command: format!("\"{t}\""),
                    });
                }
            }
        }

        if let Some(service) = task_service() {
            // SAFETY: COM call on an interface we own.
            if let Ok(rootf) = unsafe { service.GetFolder(&BSTR::from(r"\")) } {
                collect_tasks(&rootf, &mut out);
            }
        }

        if let Ok(services) = open_key(HKEY_LOCAL_MACHINE, SERVICES_KEY, KEY_READ) {
            for i in 0.. {
                let mut name = [0u16; 256];
                let mut len = name.len() as u32;
                // SAFETY: buffer and length match.
                let rc = unsafe {
                    RegEnumKeyExW(
                        services.0,
                        i,
                        Some(PWSTR(name.as_mut_ptr())),
                        &mut len,
                        None,
                        None,
                        None,
                        None,
                    )
                };
                if rc != ERROR_SUCCESS {
                    break;
                }
                let name = String::from_utf16_lossy(&name[..len as usize]);
                let Ok(svc) = open_key(
                    HKEY_LOCAL_MACHINE,
                    &format!(r"{SERVICES_KEY}\{name}"),
                    KEY_QUERY_VALUE,
                ) else {
                    continue;
                };
                if let Some(command) =
                    query_value(&svc, "ImagePath").and_then(|(k, d)| reg_string(k, &d))
                {
                    out.push(AutostartEntry {
                        location: AutostartLocation::Service { name },
                        command,
                    });
                }
            }
        }
        out
    }

    fn remove(&self, entry: &AutostartEntry) -> Result<Undo, String> {
        let unchanged = || "the entry changed since it was listed; left alone".to_string();
        match &entry.location {
            AutostartLocation::RegistryValue {
                hive,
                wow64_32,
                key,
                value,
            } => {
                let k = open_key(
                    root(*hive),
                    key,
                    KEY_QUERY_VALUE | KEY_SET_VALUE | view(*wow64_32),
                )?;
                let (kind, data) = query_value(&k, value).ok_or("value no longer exists")?;
                if reg_string(kind, &data).as_deref() != Some(entry.command.as_str()) {
                    return Err(unchanged());
                }
                // SAFETY: valid key handle.
                let rc = unsafe { RegDeleteValueW(k.0, &HSTRING::from(value.as_str())) };
                if rc != ERROR_SUCCESS {
                    return Err(win32_message(rc.0));
                }
                Ok(Undo::RegistryValue {
                    hive: *hive,
                    wow64_32: *wow64_32,
                    key: key.clone(),
                    value: value.clone(),
                    kind,
                    data,
                })
            }
            AutostartLocation::StartupFile { path } => {
                std::fs::create_dir_all(&self.undo_dir).map_err(|e| e.to_string())?;
                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or_default();
                let name = path.file_name().ok_or("no file name")?.to_string_lossy();
                let moved_to = self.undo_dir.join(format!("{stamp}-{name}"));
                std::fs::rename(path, &moved_to)
                    .or_else(|_| {
                        std::fs::copy(path, &moved_to)?;
                        std::fs::remove_file(path)
                    })
                    .map_err(|e| e.to_string())?;
                Ok(Undo::StartupFile {
                    original: path.clone(),
                    moved_to,
                })
            }
            AutostartLocation::ScheduledTask { path } => {
                let _com = Com::init();
                let service = task_service().ok_or("Task Scheduler unavailable")?;
                let (folder, name) = split_task_path(path);
                // SAFETY: COM calls on interfaces we own.
                unsafe {
                    let folder = service
                        .GetFolder(&BSTR::from(folder.as_str()))
                        .map_err(|e| e.message())?;
                    let task = folder
                        .GetTask(&BSTR::from(name.as_str()))
                        .map_err(|e| e.message())?;
                    let xml = task.Xml().map_err(|e| e.message())?.to_string();
                    folder
                        .DeleteTask(&BSTR::from(name.as_str()), 0)
                        .map_err(|e| e.message())?;
                    Ok(Undo::ScheduledTask {
                        path: path.clone(),
                        xml,
                    })
                }
            }
            AutostartLocation::Service { name } => {
                let k = open_key(
                    HKEY_LOCAL_MACHINE,
                    &format!(r"{SERVICES_KEY}\{name}"),
                    KEY_QUERY_VALUE | KEY_SET_VALUE,
                )?;
                let image = query_value(&k, "ImagePath").and_then(|(k, d)| reg_string(k, &d));
                if image.as_deref() != Some(entry.command.as_str()) {
                    return Err(unchanged());
                }
                let previous_start = query_value(&k, "Start")
                    .filter(|(kind, d)| *kind == REG_DWORD.0 && d.len() == 4)
                    .map(|(_, d)| u32::from_le_bytes([d[0], d[1], d[2], d[3]]))
                    .ok_or("service has no Start value")?;
                set_dword(&k, "Start", SERVICE_DISABLED)?;
                Ok(Undo::Service {
                    name: name.clone(),
                    previous_start,
                })
            }
        }
    }

    fn restore(&self, undo: &Undo) -> Result<(), String> {
        match undo {
            Undo::RegistryValue {
                hive,
                wow64_32,
                key,
                value,
                kind,
                data,
            } => {
                let k = open_key(root(*hive), key, KEY_SET_VALUE | view(*wow64_32))?;
                // SAFETY: valid key; data slice is the original bytes.
                let rc = unsafe {
                    RegSetValueExW(
                        k.0,
                        &HSTRING::from(value.as_str()),
                        None,
                        REG_VALUE_TYPE(*kind),
                        Some(data),
                    )
                };
                if rc == ERROR_SUCCESS {
                    Ok(())
                } else {
                    Err(win32_message(rc.0))
                }
            }
            Undo::StartupFile { original, moved_to } => {
                std::fs::rename(moved_to, original).map_err(|e| e.to_string())
            }
            Undo::ScheduledTask { path, xml } => {
                let _com = Com::init();
                let service = task_service().ok_or("Task Scheduler unavailable")?;
                let (folder, name) = split_task_path(path);
                let empty = VARIANT::default();
                // SAFETY: COM calls on interfaces we own.
                unsafe {
                    service
                        .GetFolder(&BSTR::from(folder.as_str()))
                        .and_then(|f| {
                            f.RegisterTask(
                                &BSTR::from(name.as_str()),
                                &BSTR::from(xml.as_str()),
                                TASK_CREATE_OR_UPDATE.0,
                                &empty,
                                &empty,
                                TASK_LOGON_NONE,
                                &empty,
                            )
                        })
                        .map(|_| ())
                        .map_err(|e| e.message())
                }
            }
            Undo::Service {
                name,
                previous_start,
            } => {
                let k = open_key(
                    HKEY_LOCAL_MACHINE,
                    &format!(r"{SERVICES_KEY}\{name}"),
                    KEY_SET_VALUE,
                )?;
                set_dword(&k, "Start", *previous_start)
            }
        }
    }
}

fn set_dword(key: &Key, name: &str, v: u32) -> Result<(), String> {
    // SAFETY: valid key; 4-byte data.
    let rc = unsafe {
        RegSetValueExW(
            key.0,
            &HSTRING::from(name),
            None,
            REG_DWORD,
            Some(&v.to_le_bytes()),
        )
    };
    if rc == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(win32_message(rc.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_task_paths() {
        assert_eq!(
            split_task_path(r"\Updater"),
            (r"\".into(), "Updater".into())
        );
        assert_eq!(
            split_task_path(r"\Microsoft\Windows\Defrag\ScheduledDefrag"),
            (
                r"\Microsoft\Windows\Defrag".into(),
                "ScheduledDefrag".into()
            )
        );
    }

    #[test]
    fn lists_own_process() {
        let os = WindowsOps;
        let me = std::process::id();
        let procs = os.processes();
        assert!(procs.iter().any(|p| p.pid == me));
        assert!(os.creation_time(me).is_some());
        assert_eq!(os.image_path(me), std::env::current_exe().ok());
        let cmd = os.command_line(me).unwrap();
        assert!(cmd.contains("poisav_response"), "{cmd}");
        assert!(os.user(me).is_some());
        assert!(os.session_id(me).is_some());
        let _ = os.tcp_connections(me);
    }
}

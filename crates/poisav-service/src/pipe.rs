//! The named pipe `\\.\pipe\PoisAV` that carries the admin API.
//!
//! Security:
//!
//! - The pipe's DACL ([`SERVICE_PIPE_SDDL`]) lets only SYSTEM and the
//!   Administrators group connect. A non-elevated admin's token has the
//!   Administrators group switched off, so `poisav status` needs an elevated
//!   prompt, like every other admin tool.
//! - Remote clients are rejected (`PIPE_REJECT_REMOTE_CLIENTS`).
//! - The first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so if
//!   another program already owns the name, the service refuses to start the API
//!   instead of sharing it. A fresh instance is always created before the
//!   current one is handed off, so the name is never free while the service runs.
//! - The client connects with "identification" impersonation level, so a fake
//!   server can't act as the administrator.

#![cfg(windows)]

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{FromRawHandle, RawHandle};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows::core::HSTRING;
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL,
    INVALID_HANDLE_VALUE,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::Storage::FileSystem::{
    FlushFileBuffers, FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use crate::api::{parse_request, Request, Response, MAX_REQUEST};

/// Only SYSTEM and Administrators, nothing inherited.
pub const SERVICE_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

/// For tests only: also lets any signed-in user connect, so tests can run
/// without elevation.
pub const TEST_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)";

const SECURITY_SQOS_PRESENT: u32 = 0x0010_0000;
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
const BUFFER: u32 = 64 * 1024;

/// A security descriptor made from an SDDL string, freed on drop.
pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

// The descriptor is plain memory owned by this value; Windows doesn't tie it to
// a thread.
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    /// Parses SDDL, e.g. [`SERVICE_PIPE_SDDL`].
    pub fn from_sddl(sddl: &str) -> io::Result<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .map_err(io::Error::from)?;
        Ok(SecurityDescriptor(sd))
    }

    /// The raw pointer, valid while `self` lives.
    pub fn as_ptr(&self) -> PSECURITY_DESCRIPTOR {
        self.0
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0 .0)));
        }
    }
}

fn create_instance(name: &str, sd: &SecurityDescriptor, first: bool) -> io::Result<HANDLE> {
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.as_ptr().0,
        bInheritHandle: false.into(),
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let handle = unsafe {
        CreateNamedPipeW(
            &HSTRING::from(name),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            BUFFER,
            BUFFER,
            0,
            Some(&attributes),
        )
    };
    if handle == INVALID_HANDLE_VALUE || handle.is_invalid() {
        return Err(io::Error::last_os_error());
    }
    Ok(handle)
}

/// Waits for a client on `handle`.
fn accept(handle: HANDLE) -> io::Result<()> {
    match unsafe { ConnectNamedPipe(handle, None) } {
        Ok(()) => Ok(()),
        Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Handles requests on a pipe until stopped.
pub struct PipeServer {
    name: String,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// What the server calls for each request.
pub type Handler = Arc<dyn Fn(Request) -> Response + Send + Sync>;

impl PipeServer {
    /// Creates the pipe and starts serving. Fails if another program already
    /// owns the name.
    pub fn start(name: &str, sddl: &str, handler: Handler) -> io::Result<Self> {
        let sd = SecurityDescriptor::from_sddl(sddl)?;
        let first = create_instance(name, &sd, true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let (name, stop) = (name.to_string(), stop.clone());
            let first = first.0 as usize;
            std::thread::Builder::new()
                .name("poisav-pipe".into())
                .spawn(move || serve(&name, sd, HANDLE(first as *mut c_void), stop, handler))?
        };
        Ok(PipeServer {
            name: name.to_string(),
            stop,
            thread: Some(thread),
        })
    }

    /// Stops serving and waits for the server thread.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // Wake the thread blocked waiting for a client.
        let woke = open_client(&self.name, Duration::from_secs(2)).is_ok();
        if let Some(t) = self.thread.take() {
            if woke {
                let _ = t.join();
            }
        }
    }
}

impl Drop for PipeServer {
    fn drop(&mut self) {
        if self.thread.is_some() {
            self.shutdown();
        }
    }
}

fn serve(
    name: &str,
    sd: SecurityDescriptor,
    first: HANDLE,
    stop: Arc<AtomicBool>,
    handler: Handler,
) {
    let mut current = first;
    loop {
        let connected = accept(current);
        if stop.load(Ordering::SeqCst) {
            unsafe {
                let _ = CloseHandle(current);
            }
            return;
        }
        // Hold the name with a fresh instance before handing this one off.
        let next = loop {
            match create_instance(name, &sd, false) {
                Ok(h) => break h,
                Err(_) if stop.load(Ordering::SeqCst) => {
                    unsafe {
                        let _ = CloseHandle(current);
                    }
                    return;
                }
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        // SAFETY: `current` is an open pipe handle that nothing else owns; the
        // File closes it.
        let file = unsafe { File::from_raw_handle(current.0 as RawHandle) };
        if connected.is_ok() {
            let handler = handler.clone();
            let _ = std::thread::Builder::new()
                .name("poisav-pipe-client".into())
                .spawn(move || {
                    let _ = answer(file, &handler);
                });
        }
        current = next;
    }
}

/// Reads one request line, answers it, and flushes.
fn answer(file: File, handler: &Handler) -> io::Result<()> {
    let mut line = Vec::new();
    BufReader::new(&file)
        .take(MAX_REQUEST as u64 + 1)
        .read_until(b'\n', &mut line)?;
    let response = match parse_request(line.trim_ascii()) {
        Ok(request) => handler(request),
        Err(e) => e,
    };
    let mut out = serde_json::to_vec(&response).map_err(io::Error::other)?;
    out.push(b'\n');
    (&file).write_all(&out)?;
    unsafe {
        let _ = FlushFileBuffers(HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(
            &file,
        )));
    }
    Ok(())
}

fn open_client(name: &str, wait: Duration) -> io::Result<File> {
    let deadline = Instant::now() + wait;
    loop {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION)
            .open(name)
        {
            Ok(f) => return Ok(f),
            Err(e)
                if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
}

/// Why a call to the service failed.
#[derive(Debug, thiserror::Error)]
pub enum CallError {
    /// No pipe: the service isn't running.
    #[error("the PoisAV service isn't running (no pipe {0})")]
    NotRunning(String),
    /// The DACL refused us.
    #[error("access denied: run this from an elevated (administrator) prompt")]
    AccessDenied,
    /// Anything else.
    #[error("talking to the service: {0}")]
    Io(#[from] io::Error),
    /// The answer wasn't valid.
    #[error("the service sent an invalid answer: {0}")]
    BadAnswer(String),
}

/// Sends one request and waits for the answer.
pub fn call(name: &str, request: &Request) -> Result<Response, CallError> {
    let file = open_client(name, Duration::from_secs(5)).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound => CallError::NotRunning(name.to_string()),
        io::ErrorKind::PermissionDenied => CallError::AccessDenied,
        _ => CallError::Io(e),
    })?;
    let mut line = serde_json::to_vec(request).map_err(io::Error::other)?;
    line.push(b'\n');
    (&file).write_all(&line)?;
    let mut answer = Vec::new();
    (&file).read_to_end(&mut answer)?;
    serde_json::from_slice(answer.trim_ascii()).map_err(|e| CallError::BadAnswer(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_dacls_parse() {
        SecurityDescriptor::from_sddl(SERVICE_PIPE_SDDL).unwrap();
        SecurityDescriptor::from_sddl(TEST_PIPE_SDDL).unwrap();
        assert!(SecurityDescriptor::from_sddl("D:(nonsense)").is_err());
    }

    #[test]
    fn the_service_dacl_names_only_system_and_administrators() {
        // "P" = protected (nothing inherited); one allow ACE each for SY and BA.
        assert!(SERVICE_PIPE_SDDL.starts_with("D:P"));
        let aces: Vec<&str> = SERVICE_PIPE_SDDL
            .trim_start_matches("D:P")
            .split(['(', ')'])
            .filter(|s| !s.is_empty())
            .collect();
        assert_eq!(aces, ["A;;GA;;;SY", "A;;GA;;;BA"]);
    }
}

//! Small Windows helpers: drive-letter devices, elevation and process names.

use std::path::PathBuf;

use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// `(device, drive)` for every drive letter in use, such as
/// `("\Device\HarddiskVolume3", "C:")`.
pub fn dos_devices() -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut buf = vec![0u16; 1024];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        // SAFETY: `HSTRING` is NUL-terminated and `buf` is a valid, writable buffer.
        let len = unsafe { QueryDosDeviceW(&HSTRING::from(drive.as_str()), Some(&mut buf)) };
        if len == 0 {
            continue;
        }
        // The result is a list of NUL-separated strings; the first is the current target.
        let first: Vec<u16> = buf.iter().take_while(|&&c| c != 0).copied().collect();
        out.push((String::from_utf16_lossy(&first), drive));
    }
    out
}

/// True when the current process runs with administrator rights (elevated token).
pub fn is_elevated() -> bool {
    let mut token = HANDLE::default();
    // SAFETY: GetCurrentProcess returns a pseudo-handle; `token` receives a real
    // handle that we close below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
        return false;
    }
    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: the buffer is a TOKEN_ELEVATION of exactly the size we pass.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )
    }
    .is_ok();
    // SAFETY: `token` is a handle we own.
    unsafe {
        let _ = CloseHandle(token);
    }
    ok && elevation.TokenIsElevated != 0
}

/// The full path of a running process's executable, if we are allowed to see it.
pub fn process_image_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: plain handle-returning call; closed below.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    // SAFETY: `buf` holds `len` u16s and stays alive for the call.
    let result = unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        )
    };
    // SAFETY: `process` is a handle we own.
    unsafe {
        let _ = CloseHandle(process);
    }
    result.ok()?;
    Some(PathBuf::from(String::from_utf16_lossy(
        &buf[..len as usize],
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_drive_has_a_device() {
        let devices = dos_devices();
        assert!(
            devices
                .iter()
                .any(|(dev, drive)| drive == "C:" && dev.starts_with(r"\Device\")),
            "{devices:?}"
        );
    }

    #[test]
    fn own_image_path_is_found() {
        let path = process_image_path(std::process::id()).unwrap();
        assert!(path.is_absolute());
    }
}

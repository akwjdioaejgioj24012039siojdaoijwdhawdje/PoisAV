//! DPAPI and delete-on-reboot.

use std::path::Path;

use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};
use windows::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT};

use crate::key::Scope;
use crate::VaultError;

/// Mixed into the DPAPI call, so other programs using DPAPI the same way can't
/// unwrap PoisAV's key by accident.
const ENTROPY: &[u8] = b"PoisAV quarantine vault key v1";

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

fn flags(scope: Scope) -> u32 {
    match scope {
        Scope::Machine => CRYPTPROTECT_UI_FORBIDDEN | CRYPTPROTECT_LOCAL_MACHINE,
        Scope::User => CRYPTPROTECT_UI_FORBIDDEN,
    }
}

/// Copies DPAPI output and frees it.
unsafe fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
    // SAFETY: DPAPI returned `cbData` bytes at `pbData`, allocated with LocalAlloc.
    unsafe {
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(out.pbData.cast())));
        v
    }
}

pub(crate) fn dpapi_protect(data: &[u8], scope: Scope) -> Result<Vec<u8>, VaultError> {
    let mut out = CRYPT_INTEGER_BLOB::default();
    let entropy = blob(ENTROPY);
    // SAFETY: input blobs point at live slices; DPAPI only reads them.
    unsafe {
        CryptProtectData(
            &blob(data),
            &HSTRING::from("PoisAV quarantine key"),
            Some(&entropy),
            None,
            None,
            flags(scope),
            &mut out,
        )
        .map_err(|e| VaultError::Key(format!("DPAPI protect failed: {e}")))?;
        Ok(take(out))
    }
}

pub(crate) fn dpapi_unprotect(data: &[u8], scope: Scope) -> Result<Vec<u8>, VaultError> {
    let mut out = CRYPT_INTEGER_BLOB::default();
    let entropy = blob(ENTROPY);
    // SAFETY: input blobs point at live slices; DPAPI only reads them.
    unsafe {
        CryptUnprotectData(
            &blob(data),
            None,
            Some(&entropy),
            None,
            None,
            flags(scope),
            &mut out,
        )
        .map_err(|e| {
            VaultError::Key(format!(
                "DPAPI could not unwrap the vault key (another user or machine?): {e}"
            ))
        })?;
        Ok(take(out))
    }
}

/// Asks Windows to delete `path` at the next restart. Needs administrator rights.
pub(crate) fn delete_at_reboot(path: &Path) -> Result<(), String> {
    // SAFETY: plain call with a valid path string.
    unsafe {
        MoveFileExW(
            &HSTRING::from(path.as_os_str()),
            PCWSTR::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    }
    .map_err(|e| e.message())
}

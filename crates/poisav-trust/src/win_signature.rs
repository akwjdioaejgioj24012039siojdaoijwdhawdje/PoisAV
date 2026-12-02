//! Windows signature checks: embedded Authenticode first, then catalogs.
//!
//! Most programs that ship with Windows (notepad.exe, explorer.exe and so on) have
//! no signature inside the file. Instead, Microsoft lists their hashes in signed
//! catalog files under `C:\Windows\System32\CatRoot`. So a file with no embedded
//! signature is hashed and looked up in the catalog database before it is called
//! unsigned.

use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::core::{GUID, HSTRING, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows::Win32::Security::Cryptography::{
    CertGetNameStringW, BCRYPT_SHA1_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
    CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG, WTD_CHOICE_FILE,
    WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

use crate::signature::{SignatureSource, SignatureStatus, SignatureVerifier};

// HRESULTs WinVerifyTrust returns, as i32.
const TRUST_E_NOSIGNATURE: i32 = 0x800B0100_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003_u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001_u32 as i32;
const CRYPT_E_REVOCATION_OFFLINE: i32 = 0x80092013_u32 as i32;
const CRYPT_E_NO_REVOCATION_CHECK: i32 = 0x80092012_u32 as i32;
const CERT_E_REVOCATION_FAILURE: i32 = 0x800B010E_u32 as i32;
const CRYPT_E_REVOKED: i32 = 0x80092010_u32 as i32;
const CERT_E_REVOKED: i32 = 0x800B010C_u32 as i32;
const CERT_E_EXPIRED: i32 = 0x800B0101_u32 as i32;
const CERT_E_UNTRUSTEDROOT: i32 = 0x800B0109_u32 as i32;
const CERT_E_CHAINING: i32 = 0x800B010A_u32 as i32;
const TRUST_E_BAD_DIGEST: i32 = 0x80096010_u32 as i32;
const TRUST_E_EXPLICIT_DISTRUST: i32 = 0x800B0111_u32 as i32;
const CERT_E_WRONG_USAGE: i32 = 0x800B0110_u32 as i32;

/// Checks signatures with WinVerifyTrust and the catalog database.
///
/// Revocation is checked for the whole chain (except the root) using only what
/// Windows already has cached, so a check never waits on the network. If Windows
/// can't tell whether a certificate is revoked, the result says so
/// (`revocation_unchecked`); a certificate known to be revoked is always `Invalid`.
#[derive(Debug, Default, Clone, Copy)]
pub struct WindowsVerifier;

impl SignatureVerifier for WindowsVerifier {
    fn verify(&self, path: &Path) -> SignatureStatus {
        match verify_embedded(path) {
            Outcome::NoSignature => match verify_catalog(path) {
                Some(outcome) => outcome.into_status(SignatureSource::Catalog),
                None => SignatureStatus::Unsigned,
            },
            other => other.into_status(SignatureSource::Embedded),
        }
    }
}

enum Outcome {
    Valid {
        signer: String,
        revocation_unchecked: bool,
    },
    NoSignature,
    Invalid(String),
}

impl Outcome {
    fn into_status(self, source: SignatureSource) -> SignatureStatus {
        match self {
            Outcome::Valid {
                signer,
                revocation_unchecked,
            } => SignatureStatus::Signed {
                signer,
                source,
                revocation_unchecked,
            },
            Outcome::NoSignature => SignatureStatus::Unsigned,
            Outcome::Invalid(reason) => SignatureStatus::Invalid { reason },
        }
    }
}

fn verify_embedded(path: &Path) -> Outcome {
    let wide = HSTRING::from(path.as_os_str());
    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };
    let mut data = base_trust_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous = WINTRUST_DATA_0 {
        pFile: &mut file_info,
    };
    // SAFETY: `data` and `file_info` live for the whole call; the state is closed below.
    unsafe { run_verify(&mut data) }
}

/// Looks the file's hash up in the catalog database. `None` if no catalog lists it.
fn verify_catalog(path: &Path) -> Option<Outcome> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(7) // read | write | delete: don't get in anyone's way
        .open(path)
        .ok()?;
    let handle = HANDLE(file.as_raw_handle());
    // Modern catalogs use SHA-256; older ones SHA-1.
    for algorithm in [BCRYPT_SHA256_ALGORITHM, BCRYPT_SHA1_ALGORITHM] {
        // SAFETY: every handle acquired here is released before returning.
        if let Some(outcome) = unsafe { catalog_lookup(path, handle, algorithm) } {
            return Some(outcome);
        }
    }
    None
}

unsafe fn catalog_lookup(path: &Path, file: HANDLE, algorithm: PCWSTR) -> Option<Outcome> {
    let mut admin: isize = 0;
    unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, None) }.ok()?;

    let result = (|| {
        let mut size = 0u32;
        unsafe { CryptCATAdminCalcHashFromFileHandle2(admin, file, &mut size, None, None) }.ok()?;
        let mut hash = vec![0u8; size as usize];
        unsafe {
            CryptCATAdminCalcHashFromFileHandle2(
                admin,
                file,
                &mut size,
                Some(hash.as_mut_ptr()),
                None,
            )
        }
        .ok()?;
        hash.truncate(size as usize);

        let cat_info = unsafe { CryptCATAdminEnumCatalogFromHash(admin, &hash, None, None) };
        if cat_info == 0 {
            return None;
        }
        let mut info = CATALOG_INFO {
            cbStruct: size_of::<CATALOG_INFO>() as u32,
            wszCatalogFile: [0; 260],
        };
        let got = unsafe { CryptCATCatalogInfoFromContext(cat_info, &mut info, 0) };
        let outcome = got.ok().map(|_| {
            let member_tag: String = hash.iter().map(|b| format!("{b:02X}")).collect();
            let member_tag = HSTRING::from(member_tag);
            let member_path = HSTRING::from(path.as_os_str());
            let mut catalog = WINTRUST_CATALOG_INFO {
                cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
                dwCatalogVersion: 0,
                pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
                pcwszMemberTag: PCWSTR(member_tag.as_ptr()),
                pcwszMemberFilePath: PCWSTR(member_path.as_ptr()),
                hMemberFile: file,
                pbCalculatedFileHash: hash.as_mut_ptr(),
                cbCalculatedFileHash: hash.len() as u32,
                pcCatalogContext: std::ptr::null_mut(),
                hCatAdmin: admin,
            };
            let mut data = base_trust_data();
            data.dwUnionChoice = WTD_CHOICE_CATALOG;
            data.Anonymous = WINTRUST_DATA_0 {
                pCatalog: &mut catalog,
            };
            unsafe { run_verify(&mut data) }
        });
        unsafe {
            let _ = CryptCATAdminReleaseCatalogContext(admin, cat_info, 0);
        }
        outcome
    })();

    unsafe {
        let _ = CryptCATAdminReleaseContext(admin, 0);
    }
    result
}

fn base_trust_data() -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_WHOLECHAIN,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT,
        ..Default::default()
    }
}

/// Runs WinVerifyTrust, reads the signer, and always closes the state.
unsafe fn run_verify(data: &mut WINTRUST_DATA) -> Outcome {
    let mut action: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let status = unsafe {
        WinVerifyTrust(
            HWND(-1isize as *mut _),
            &mut action,
            data as *mut _ as *mut _,
        )
    };
    let revocation_unchecked = matches!(
        status,
        CRYPT_E_REVOCATION_OFFLINE | CRYPT_E_NO_REVOCATION_CHECK | CERT_E_REVOCATION_FAILURE
    );
    let outcome = if status == 0 || revocation_unchecked {
        match unsafe { leaf_signer(data.hWVTStateData) } {
            Some(signer) => Outcome::Valid {
                signer,
                revocation_unchecked,
            },
            None => Outcome::Invalid("could not read the signing certificate".into()),
        }
    } else {
        classify_error(status)
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        WinVerifyTrust(
            HWND(-1isize as *mut _),
            &mut action,
            data as *mut _ as *mut _,
        );
    }
    outcome
}

fn classify_error(status: i32) -> Outcome {
    let reason = match status {
        TRUST_E_NOSIGNATURE | TRUST_E_SUBJECT_FORM_UNKNOWN | TRUST_E_PROVIDER_UNKNOWN => {
            return Outcome::NoSignature
        }
        CRYPT_E_REVOKED | CERT_E_REVOKED => "the signing certificate has been revoked".into(),
        CERT_E_EXPIRED => {
            "the signing certificate expired and the signature has no timestamp".into()
        }
        CERT_E_UNTRUSTEDROOT => "the certificate chain ends in an untrusted root".into(),
        CERT_E_CHAINING => "the certificate chain could not be built".into(),
        TRUST_E_BAD_DIGEST => "the file was changed after it was signed".into(),
        TRUST_E_EXPLICIT_DISTRUST => "the certificate is explicitly distrusted".into(),
        CERT_E_WRONG_USAGE => "the certificate is not valid for code signing".into(),
        other => format!("WinVerifyTrust error 0x{:08X}", other as u32),
    };
    Outcome::Invalid(reason)
}

/// The subject name of the first signer's leaf certificate.
unsafe fn leaf_signer(state: HANDLE) -> Option<String> {
    let provider = unsafe { WTHelperProvDataFromStateData(state) };
    if provider.is_null() {
        return None;
    }
    let signer = unsafe { WTHelperGetProvSignerFromChain(provider, 0, false, 0) };
    if signer.is_null() {
        return None;
    }
    let signer = unsafe { &*signer };
    if signer.csCertChain == 0 || signer.pasCertChain.is_null() {
        return None;
    }
    let leaf = unsafe { &*signer.pasCertChain };
    if leaf.pCert.is_null() {
        return None;
    }
    let mut buf = [0u16; 512];
    let len = unsafe {
        CertGetNameStringW(
            leaf.pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            None,
            Some(&mut buf),
        )
    };
    // `len` includes the terminating NUL.
    let text = String::from_utf16_lossy(&buf[..(len as usize).saturating_sub(1)]);
    (!text.is_empty()).then_some(text)
}

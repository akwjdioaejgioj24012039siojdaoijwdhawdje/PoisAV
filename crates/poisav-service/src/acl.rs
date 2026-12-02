//! Locking down `%ProgramData%\PoisAV` so only SYSTEM and Administrators can
//! use it.
//!
//! The folder holds the vault and its key, the config, the logs and the
//! evidence. The vault key is protected with machine-scope DPAPI, which any local
//! program may ask to unwrap, so the folder's permissions are what keep ordinary
//! users and their programs out.
//!
//! The DACL is [`DATA_DIR_SDDL`]:
//!
//! - `P`: protected. Nothing is inherited from `C:\ProgramData`, which by
//!   default lets every user create files.
//! - `AI` plus `OICI` on each entry: files and folders inside get the same two
//!   entries, including ones that already exist.
//! - `FA` (full access) for `SY` (SYSTEM) and `BA` (Administrators). No one
//!   else is listed, so no one else gets in.

/// SYSTEM and Administrators full control, inherited by everything inside, and
/// nothing inherited from above.
pub const DATA_DIR_SDDL: &str = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// The parts of a DACL in SDDL form: flags and the entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SddlDacl {
    /// Flags after `D:`, e.g. `PAI`.
    pub flags: String,
    /// Each entry, without brackets, e.g. `A;OICI;FA;;;SY`.
    pub aces: Vec<String>,
}

impl SddlDacl {
    /// Splits the `D:` part of an SDDL string. Returns `None` if there is none.
    pub fn parse(sddl: &str) -> Option<SddlDacl> {
        let d = &sddl[sddl.find("D:")? + 2..];
        // Stop at a following S: (SACL) part.
        let d = match d.find("S:") {
            Some(i) if !d[..i].contains('(') || d[..i].ends_with(')') => &d[..i],
            _ => d,
        };
        let flags_end = d.find('(').unwrap_or(d.len());
        let aces = d[flags_end..]
            .split(['(', ')'])
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        Some(SddlDacl {
            flags: d[..flags_end].to_string(),
            aces,
        })
    }

    /// Whether this DACL lets only SYSTEM and Administrators in, and inherits
    /// nothing from the parent folder.
    pub fn is_admin_only(&self) -> bool {
        self.flags.contains('P')
            && !self.aces.is_empty()
            && self.aces.iter().all(|ace| {
                let f: Vec<&str> = ace.split(';').collect();
                f.len() == 6 && f[0] == "A" && matches!(f[5], "SY" | "BA")
            })
    }
}

#[cfg(windows)]
pub use win::{dacl_sddl, harden_dir, set_dacl, take_ownership};

#[cfg(windows)]
mod win {
    use std::io;
    use std::path::Path;

    use windows::core::{BOOL, HSTRING, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        SetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
        PSID, UNPROTECTED_DACL_SECURITY_INFORMATION,
    };

    use crate::pipe::SecurityDescriptor;

    /// Sets the DACL of `path` (a file or folder) from SDDL. Entries marked for
    /// inheritance are pushed down to everything already inside.
    pub fn set_dacl(path: &Path, sddl: &str) -> io::Result<()> {
        let sd = SecurityDescriptor::from_sddl(sddl)?;
        let mut present = BOOL::default();
        let mut defaulted = BOOL::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        unsafe { GetSecurityDescriptorDacl(sd.as_ptr(), &mut present, &mut dacl, &mut defaulted) }
            .map_err(io::Error::from)?;
        if !present.as_bool() || dacl.is_null() {
            return Err(io::Error::other("the SDDL has no DACL"));
        }
        let protect = if super::SddlDacl::parse(sddl).is_some_and(|d| d.flags.contains('P')) {
            PROTECTED_DACL_SECURITY_INFORMATION
        } else {
            UNPROTECTED_DACL_SECURITY_INFORMATION
        };
        let err = unsafe {
            SetNamedSecurityInfoW(
                &HSTRING::from(path.as_os_str()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | protect,
                None,
                None,
                Some(dacl),
                None,
            )
        };
        if err.is_err() {
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        Ok(())
    }

    /// Creates `path` (and parents) if needed and gives it [`super::DATA_DIR_SDDL`].
    /// Needs administrator rights on a real `%ProgramData%` folder.
    pub fn harden_dir(path: &Path) -> io::Result<()> {
        std::fs::create_dir_all(path)?;
        set_dacl(path, super::DATA_DIR_SDDL)
    }

    /// Makes the Administrators group the owner of `path` and everything inside
    /// it. An owner can always change permissions, so a folder that an ordinary
    /// user created before PoisAV was installed must change owner too. Links and
    /// junctions inside are not followed. Needs administrator rights.
    pub fn take_ownership(path: &Path) -> io::Result<()> {
        let sd = SecurityDescriptor::from_sddl("O:BA")?;
        let mut owner = PSID::default();
        let mut defaulted = BOOL::default();
        unsafe { GetSecurityDescriptorOwner(sd.as_ptr(), &mut owner, &mut defaulted) }
            .map_err(io::Error::from)?;
        set_owner_tree(path, owner)
    }

    fn set_owner_tree(path: &Path, owner: PSID) -> io::Result<()> {
        let err = unsafe {
            SetNamedSecurityInfoW(
                &HSTRING::from(path.as_os_str()),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(owner),
                None,
                None,
                None,
            )
        };
        if err.is_err() {
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        let meta = std::fs::symlink_metadata(path)?;
        if meta.is_dir() && !is_reparse_point(&meta) {
            for entry in std::fs::read_dir(path)? {
                let entry = entry?;
                let m = std::fs::symlink_metadata(entry.path())?;
                if is_reparse_point(&m) {
                    continue;
                }
                set_owner_tree(&entry.path(), owner)?;
            }
        }
        Ok(())
    }

    fn is_reparse_point(m: &std::fs::Metadata) -> bool {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }

    /// The DACL of `path`, as SDDL.
    pub fn dacl_sddl(path: &Path) -> io::Result<String> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = unsafe {
            GetNamedSecurityInfoW(
                &HSTRING::from(path.as_os_str()),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                &mut sd,
            )
        };
        if err.is_err() {
            return Err(io::Error::from_raw_os_error(err.0 as i32));
        }
        let mut text = PWSTR::null();
        let result = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION,
                &mut text,
                None,
            )
        };
        let out = result
            .map_err(io::Error::from)
            .and_then(|()| unsafe { text.to_string() }.map_err(io::Error::other));
        unsafe {
            let _ = LocalFree(Some(HLOCAL(text.0.cast())));
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_data_dir_dacl_is_admin_only_and_inherited_downwards() {
        let d = SddlDacl::parse(DATA_DIR_SDDL).unwrap();
        assert_eq!(d.flags, "PAI");
        assert_eq!(d.aces, ["A;OICI;FA;;;SY", "A;OICI;FA;;;BA"]);
        assert!(d.is_admin_only());
    }

    #[test]
    fn admin_only_check_rejects_other_principals_and_inheritance() {
        let users =
            SddlDacl::parse("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)").unwrap();
        assert!(!users.is_admin_only());
        let inherited = SddlDacl::parse("D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").unwrap();
        assert!(!inherited.is_admin_only());
        let deny = SddlDacl::parse("D:P(D;;FA;;;SY)").unwrap();
        assert!(!deny.is_admin_only());
        assert!(!SddlDacl::parse("D:P").unwrap().is_admin_only());
        assert_eq!(SddlDacl::parse("O:BA"), None);
    }

    #[test]
    fn parse_ignores_owner_and_sacl_parts() {
        let d = SddlDacl::parse("O:BAG:SYD:P(A;;FA;;;SY)S:(AU;SA;FA;;;WD)").unwrap();
        assert_eq!(d.flags, "P");
        assert_eq!(d.aces, ["A;;FA;;;SY"]);
    }

    #[cfg(windows)]
    #[test]
    fn the_sddl_converts_to_a_real_descriptor() {
        crate::pipe::SecurityDescriptor::from_sddl(DATA_DIR_SDDL).unwrap();
    }
}

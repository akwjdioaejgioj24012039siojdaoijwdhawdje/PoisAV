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
        self.is_protected() && self.grants_only_admins()
    }

    /// Whether nothing is inherited from the parent (`P`).
    pub fn is_protected(&self) -> bool {
        self.flags.contains('P')
    }

    /// Whether an entry of its own (not inherited) allows someone other than
    /// SYSTEM or Administrators in.
    pub fn explicitly_lets_others_in(&self) -> bool {
        self.aces.iter().any(|ace| {
            let f: Vec<&str> = ace.split(';').collect();
            f.len() == 6
                && matches!(f[0], "A" | "OA" | "XA" | "ZA")
                && !f[1].contains("ID")
                && !matches!(f[5], "SY" | "BA")
        })
    }

    /// Whether every entry, inherited or not, allows SYSTEM or Administrators and
    /// no one else. An empty DACL doesn't count.
    pub fn grants_only_admins(&self) -> bool {
        !self.aces.is_empty()
            && self.aces.iter().all(|ace| {
                let f: Vec<&str> = ace.split(';').collect();
                f.len() == 6 && f[0] == "A" && matches!(f[5], "SY" | "BA")
            })
    }
}

/// TrustedInstaller's SID (it has no SDDL alias).
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Whether `owner` (an SDDL alias or SID string) is SYSTEM, Administrators or
/// TrustedInstaller: the only owners whose files PoisAV trusts in its folder.
pub fn is_trusted_owner(owner: &str) -> bool {
    matches!(
        owner,
        "SY" | "BA" | "S-1-5-18" | "S-1-5-32-544" | TRUSTED_INSTALLER
    )
}

/// What is known about one file or folder, read without following links.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryFacts {
    /// Its path.
    pub path: std::path::PathBuf,
    /// Owner as SDDL (`BA`, `SY` or a SID), `None` if it couldn't be read.
    pub owner: Option<String>,
    /// DACL, `None` if it couldn't be read.
    pub dacl: Option<SddlDacl>,
    /// Whether it is a junction, link or other reparse point.
    pub reparse: bool,
}

impl EntryFacts {
    fn owner_text(&self) -> &str {
        self.owner.as_deref().unwrap_or("an unknown owner")
    }

    fn trusted_owner(&self) -> bool {
        self.owner.as_deref().is_some_and(is_trusted_owner)
    }
}

/// What to do with the data folder before using it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataDirAction {
    /// It doesn't exist: create it locked down.
    Create,
    /// Only SYSTEM and Administrators can have written it: lock it down in place.
    Harden,
    /// Someone else could have put things in it. Rename it out of the way and
    /// start a fresh folder; nothing in it is used or deleted.
    MoveAside {
        /// Why.
        reason: String,
    },
    /// A junction or link that an administrator made. Leave everything alone.
    Refuse {
        /// Why.
        reason: String,
    },
}

/// Decides what to do with the data folder from what's known about it (`top`,
/// `None` if missing) and everything inside it (`inside`, not following links).
///
/// The contents are trusted only if no one but SYSTEM, Administrators and
/// TrustedInstaller can have created them: every entry must be owned by one of
/// them and must not carry its own (protected) permissions letting anyone else in.
pub fn decide_data_dir(top: Option<&EntryFacts>, inside: &[EntryFacts]) -> DataDirAction {
    let Some(top) = top else {
        return DataDirAction::Create;
    };
    if !top.trusted_owner() {
        return DataDirAction::MoveAside {
            reason: format!(
                "{} is owned by {}, not SYSTEM or Administrators",
                top.path.display(),
                top.owner_text()
            ),
        };
    }
    if top.reparse {
        return DataDirAction::Refuse {
            reason: format!("{} is a junction or link", top.path.display()),
        };
    }
    if !top.dacl.as_ref().is_some_and(SddlDacl::grants_only_admins) {
        return DataDirAction::MoveAside {
            reason: format!(
                "{} lets others than SYSTEM and Administrators in (or its permissions can't be read)",
                top.path.display()
            ),
        };
    }
    for e in inside {
        let Some(dacl) = &e.dacl else {
            return DataDirAction::MoveAside {
                reason: format!("the permissions of {} can't be read", e.path.display()),
            };
        };
        if !e.trusted_owner() {
            return DataDirAction::MoveAside {
                reason: format!(
                    "{} is owned by {}, not SYSTEM or Administrators",
                    e.path.display(),
                    e.owner_text()
                ),
            };
        }
        if dacl.explicitly_lets_others_in() || (dacl.is_protected() && !dacl.grants_only_admins()) {
            return DataDirAction::MoveAside {
                reason: format!(
                    "{} has its own permissions that let others in",
                    e.path.display()
                ),
            };
        }
    }
    if let Some(e) = inside.iter().find(|e| e.reparse) {
        return DataDirAction::Refuse {
            reason: format!("{} is a junction or link", e.path.display()),
        };
    }
    DataDirAction::Harden
}

/// `None` if `config.toml` can be trusted: its folder is owned by SYSTEM or
/// Administrators and admin-only, and the file (if there is one) is owned by them,
/// lets no one else in and is not a link. Otherwise, why not.
pub fn config_trust_problem(dir: &EntryFacts, file: Option<&EntryFacts>) -> Option<String> {
    if dir.reparse {
        return Some(format!("{} is a junction or link", dir.path.display()));
    }
    if !dir.trusted_owner() {
        return Some(format!(
            "{} is owned by {}",
            dir.path.display(),
            dir.owner_text()
        ));
    }
    if !dir.dacl.as_ref().is_some_and(SddlDacl::is_admin_only) {
        return Some(format!(
            "{} is not locked to SYSTEM and Administrators",
            dir.path.display()
        ));
    }
    let file = file?;
    if file.reparse {
        return Some(format!("{} is a link", file.path.display()));
    }
    if !file.trusted_owner() {
        return Some(format!(
            "{} is owned by {}",
            file.path.display(),
            file.owner_text()
        ));
    }
    if !file.dacl.as_ref().is_some_and(SddlDacl::grants_only_admins) {
        return Some(format!(
            "{} lets someone other than SYSTEM and Administrators in",
            file.path.display()
        ));
    }
    None
}

#[cfg(windows)]
pub use win::{
    config_trust_problem_at, dacl_sddl, entry_facts, harden_dir, prepare_data_dir, set_dacl,
    take_ownership,
};

#[cfg(windows)]
mod win {
    use std::io;
    use std::os::windows::fs::MetadataExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::{Path, PathBuf};

    use windows::core::{BOOL, HSTRING, PWSTR};
    use windows::Win32::Foundation::{LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        ConvertSecurityDescriptorToStringSecurityDescriptorW, GetNamedSecurityInfoW,
        GetSecurityInfo, SetNamedSecurityInfoW, SetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, ACL, DACL_SECURITY_INFORMATION,
        OBJECT_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        UNPROTECTED_DACL_SECURITY_INFORMATION,
    };
    use windows::Win32::Storage::FileSystem::{
        CreateDirectoryW, CreateFileW, GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_DATA, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING, READ_CONTROL, WRITE_OWNER,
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

    /// Access that makes [`pin`] hold a name. Windows only looks at share modes for
    /// handles that read, write or delete, so one with `READ_CONTROL` alone would let
    /// others rename or delete the entry.
    const HOLD: u32 = READ_CONTROL.0 | FILE_READ_DATA.0;

    /// Locks `path` down to [`super::DATA_DIR_SDDL`], creating it (and its
    /// parents) if needed. A new folder is created with that DACL already in
    /// place. Refuses, changing nothing, if the folder or anything inside it is a
    /// junction or link. Everything inside loses any permissions of its own and
    /// just inherits the folder's. Needs administrator rights on a real
    /// `%ProgramData%` folder.
    pub fn harden_dir(path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        match std::fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => create_locked_dir(path)?,
            Err(e) => return Err(e),
            Ok(_) => {}
        }
        let top = pin(path, HOLD)?;
        if top.reparse {
            return Err(refuse(path));
        }
        let inside = scan(path)?;
        if let Some(e) = inside.iter().find(|e| e.reparse) {
            return Err(refuse(&e.path));
        }
        // Children first, while they can still be opened: drop their own DACLs so
        // they inherit. Then the folder's DACL, which flows down to all of them.
        for e in &inside {
            let pinned = pin(&e.path, HOLD)?;
            if pinned.reparse {
                return Err(refuse(&e.path));
            }
            // The handle stays open without delete sharing, so the name can't be
            // swapped for a link while the DACL is set by name.
            set_dacl(&e.path, "D:AI")?;
            drop(pinned);
        }
        set_dacl(path, super::DATA_DIR_SDDL)
    }

    /// A Windows API error as a plain Win32 error code.
    fn win(e: windows::core::Error) -> io::Error {
        let code = e.code().0 as u32;
        if code & 0xFFFF_0000 == 0x8007_0000 {
            io::Error::from_raw_os_error((code & 0xFFFF) as i32)
        } else {
            io::Error::other(e)
        }
    }

    fn refuse(path: &Path) -> io::Error {
        io::Error::other(format!(
            "{} is a junction or link; refusing to change permissions through it",
            path.display()
        ))
    }

    /// Creates one folder with [`super::DATA_DIR_SDDL`] from the start, so there
    /// is no moment when others could put things in it.
    fn create_locked_dir(path: &Path) -> io::Result<()> {
        let sd = SecurityDescriptor::from_sddl(super::DATA_DIR_SDDL)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.as_ptr().0,
            bInheritHandle: false.into(),
        };
        unsafe { CreateDirectoryW(&HSTRING::from(path.as_os_str()), Some(&attributes)) }
            .map_err(win)
    }

    /// Gets `path` ready as the data folder (see [`super::decide_data_dir`]):
    /// creates it, hardens it in place, or, if someone other than SYSTEM or
    /// Administrators could have put things in it, renames it to
    /// `<name>.untrusted-<seconds>` and starts a fresh one. Then makes
    /// Administrators the owner of everything. Returns the folder it was moved to,
    /// and why, if it was moved. Needs administrator rights.
    pub fn prepare_data_dir(path: &Path) -> io::Result<Option<(PathBuf, String)>> {
        // Twice at most: the second look catches anything planted between the
        // first look and the lock-down.
        for _ in 0..2 {
            let top = match std::fs::symlink_metadata(path) {
                Ok(_) => Some(entry_facts(path)?),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            let inside = match &top {
                Some(t) if !t.reparse && t.dacl.is_some() => scan(path)?,
                _ => Vec::new(),
            };
            match super::decide_data_dir(top.as_ref(), &inside) {
                super::DataDirAction::Create => match create_fresh(path) {
                    Ok(()) => return Ok(None),
                    // Something appeared since the look: look again.
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => return Err(e),
                },
                super::DataDirAction::MoveAside { reason } => {
                    let aside = aside_name(path);
                    // Renames a junction itself, never what it points to.
                    std::fs::rename(path, &aside)?;
                    // Never fall back to hardening whatever is there now: a user
                    // could have renamed a prepared folder into place.
                    create_fresh(path).map_err(|e| {
                        io::Error::new(
                            e.kind(),
                            format!(
                                "{} was moved to {}, but a fresh folder couldn't be created: {e}",
                                path.display(),
                                aside.display()
                            ),
                        )
                    })?;
                    return Ok(Some((aside, reason)));
                }
                super::DataDirAction::Refuse { reason } => {
                    return Err(io::Error::other(reason));
                }
                super::DataDirAction::Harden => {
                    harden_dir(path)?;
                    // Look again before handing everything to Administrators,
                    // which would hide who created it: something planted
                    // between the first look and the lock-down shows up now.
                    let top = entry_facts(path)?;
                    let again = scan(path)?;
                    if super::decide_data_dir(Some(&top), &again) == super::DataDirAction::Harden {
                        take_ownership(path)?;
                        return Ok(None);
                    }
                }
            }
        }
        Err(io::Error::other(format!(
            "{} keeps changing while it is being locked down",
            path.display()
        )))
    }

    /// Creates `path` locked down from the start (failing with `AlreadyExists`
    /// if anything is there) and hands it to Administrators. Being new, empty
    /// and admin-only from its first moment, nothing in it can be someone
    /// else's.
    fn create_fresh(path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        create_locked_dir(path)?;
        take_ownership(path)
    }

    fn aside_name(path: &Path) -> PathBuf {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let mut n = 0;
        loop {
            let suffix = if n == 0 {
                String::new()
            } else {
                format!("-{n}")
            };
            let aside = path.with_file_name(format!("{name}.untrusted-{secs}{suffix}"));
            if std::fs::symlink_metadata(&aside).is_err() {
                return aside;
            }
            n += 1;
        }
    }

    /// Makes the Administrators group the owner of `path` and everything inside
    /// it. An owner can always change permissions, so a folder that an ordinary
    /// user created before PoisAV was installed must change owner too. Links and
    /// junctions are never followed: each entry is opened without following one
    /// and its owner set through that handle. Needs administrator rights.
    pub fn take_ownership(path: &Path) -> io::Result<()> {
        let sd = SecurityDescriptor::from_sddl("O:BA")?;
        let mut owner = PSID::default();
        let mut defaulted = BOOL::default();
        unsafe { GetSecurityDescriptorOwner(sd.as_ptr(), &mut owner, &mut defaulted) }
            .map_err(io::Error::from)?;
        set_owner_tree(path, owner)
    }

    fn set_owner_tree(path: &Path, owner: PSID) -> io::Result<()> {
        let pinned = pin(path, WRITE_OWNER.0 | READ_CONTROL.0)?;
        if pinned.reparse {
            return Ok(());
        }
        let err = unsafe {
            SetSecurityInfo(
                pinned.handle(),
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
        if pinned.dir {
            for entry in std::fs::read_dir(path)? {
                set_owner_tree(&entry?.path(), owner)?;
            }
        }
        Ok(())
    }

    /// An entry opened without following a link. While it is open, it can't be
    /// renamed, deleted or replaced.
    struct Pinned {
        file: std::fs::File,
        reparse: bool,
        dir: bool,
    }

    impl Pinned {
        fn handle(&self) -> HANDLE {
            HANDLE(self.file.as_raw_handle())
        }
    }

    fn pin(path: &Path, access: u32) -> io::Result<Pinned> {
        let h = unsafe {
            CreateFileW(
                &HSTRING::from(path.as_os_str()),
                access,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .map_err(win)?;
        // SAFETY: a fresh handle we own; File closes it.
        let file = unsafe { std::fs::File::from_raw_handle(h.0) };
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        unsafe { GetFileInformationByHandle(HANDLE(file.as_raw_handle()), &mut info) }
            .map_err(win)?;
        Ok(Pinned {
            file,
            reparse: info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
            dir: info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
        })
    }

    /// Owner, DACL and whether `path` is a link, read without following one.
    /// What can't be read is `None`.
    pub fn entry_facts(path: &Path) -> io::Result<super::EntryFacts> {
        let mut facts = super::EntryFacts {
            path: path.to_path_buf(),
            owner: None,
            dacl: None,
            reparse: std::fs::symlink_metadata(path)
                .map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0)?,
        };
        let Ok(pinned) = pin(path, READ_CONTROL.0) else {
            return Ok(facts);
        };
        facts.reparse = pinned.reparse;
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let err = unsafe {
            GetSecurityInfo(
                pinned.handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                None,
                None,
                None,
                None,
                Some(&mut sd),
            )
        };
        if err.is_err() {
            return Ok(facts);
        }
        facts.owner = sd_string(sd, OWNER_SECURITY_INFORMATION)
            .ok()
            .and_then(|s| s.strip_prefix("O:").map(str::to_string));
        facts.dacl = sd_string(sd, DACL_SECURITY_INFORMATION)
            .ok()
            .and_then(|s| super::SddlDacl::parse(&s));
        unsafe {
            let _ = LocalFree(Some(HLOCAL(sd.0)));
        }
        Ok(facts)
    }

    fn sd_string(
        sd: PSECURITY_DESCRIPTOR,
        what: OBJECT_SECURITY_INFORMATION,
    ) -> io::Result<String> {
        let mut text = PWSTR::null();
        let result = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd,
                SDDL_REVISION_1,
                what,
                &mut text,
                None,
            )
        };
        let out = result
            .map_err(io::Error::from)
            .and_then(|()| unsafe { text.to_string() }.map_err(io::Error::other));
        unsafe {
            let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        }
        out
    }

    /// Facts for everything inside `dir`, parents before children, without
    /// going into links. A folder that can't be listed is reported with an
    /// unknown DACL.
    fn scan(dir: &Path) -> io::Result<Vec<super::EntryFacts>> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            let entries = match std::fs::read_dir(&d) {
                Ok(rd) => rd,
                Err(_) => {
                    out.push(super::EntryFacts {
                        path: d,
                        owner: None,
                        dacl: None,
                        reparse: false,
                    });
                    continue;
                }
            };
            for entry in entries {
                let p = entry?.path();
                let facts = entry_facts(&p)?;
                let meta = std::fs::symlink_metadata(&p)?;
                if meta.is_dir() && !facts.reparse {
                    stack.push(p);
                }
                out.push(facts);
            }
        }
        Ok(out)
    }

    /// `None` if `config` (a `config.toml`) can be trusted; see
    /// [`super::config_trust_problem`]. A missing folder or file is fine: then
    /// the defaults are used anyway.
    pub fn config_trust_problem_at(config: &Path) -> Option<String> {
        let dir = config.parent()?;
        if std::fs::symlink_metadata(dir).is_err() {
            return None;
        }
        let dir_facts = match entry_facts(dir) {
            Ok(f) => f,
            Err(e) => return Some(format!("{}: {e}", dir.display())),
        };
        let file_facts = match std::fs::symlink_metadata(config) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            _ => match entry_facts(config) {
                Ok(f) => Some(f),
                Err(e) => return Some(format!("{}: {e}", config.display())),
            },
        };
        super::config_trust_problem(&dir_facts, file_facts.as_ref())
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

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_held_folder_cannot_be_swapped() {
            let dir = tempfile::tempdir().unwrap();
            let held = dir.path().join("data");
            std::fs::create_dir(&held).unwrap();
            let pinned = pin(&held, HOLD).unwrap();
            assert!(std::fs::rename(&held, dir.path().join("other")).is_err());
            assert!(std::fs::remove_dir(&held).is_err());
            drop(pinned);
            std::fs::remove_dir(&held).unwrap();
        }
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

    const USER: &str = "S-1-5-21-1-2-3-1001";
    const TI: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

    fn entry(path: &str, owner: &str, dacl: &str) -> EntryFacts {
        EntryFacts {
            path: path.into(),
            owner: Some(owner.into()),
            dacl: SddlDacl::parse(dacl),
            reparse: false,
        }
    }

    fn admin_dir(path: &str) -> EntryFacts {
        entry(path, "BA", DATA_DIR_SDDL)
    }

    fn inherited(path: &str, owner: &str) -> EntryFacts {
        entry(path, owner, "D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)")
    }

    #[test]
    fn trusted_owners_are_system_administrators_and_trustedinstaller() {
        for o in ["SY", "BA", "S-1-5-18", "S-1-5-32-544", TI] {
            assert!(is_trusted_owner(o), "{o}");
        }
        for o in [USER, "BU", "WD", "AU", "S-1-5-32-545", ""] {
            assert!(!is_trusted_owner(o), "{o}");
        }
    }

    #[test]
    fn grants_only_admins_allows_inherited_entries() {
        let d = SddlDacl::parse("D:AI(A;ID;FA;;;SY)(A;ID;FA;;;BA)").unwrap();
        assert!(d.grants_only_admins());
        assert!(!d.is_admin_only(), "not protected");
        let d = SddlDacl::parse("D:AI(A;ID;FA;;;SY)(A;;FA;;;BU)").unwrap();
        assert!(!d.grants_only_admins());
        assert!(!SddlDacl::parse("D:AI").unwrap().grants_only_admins());
    }

    #[test]
    fn a_missing_folder_is_created() {
        assert_eq!(decide_data_dir(None, &[]), DataDirAction::Create);
    }

    #[test]
    fn a_folder_owned_by_a_user_is_moved_aside() {
        let top = entry(r"C:\ProgramData\PoisAV", USER, "D:PAI(A;OICI;FA;;;WD)");
        assert!(matches!(
            decide_data_dir(Some(&top), &[]),
            DataDirAction::MoveAside { .. }
        ));
        // Unknown owner (couldn't be read): same.
        let mut unknown = admin_dir(r"C:\ProgramData\PoisAV");
        unknown.owner = None;
        assert!(matches!(
            decide_data_dir(Some(&unknown), &[]),
            DataDirAction::MoveAside { .. }
        ));
    }

    #[test]
    fn a_junction_planted_by_a_user_is_moved_aside_but_an_admin_one_is_refused() {
        let mut j = entry(r"C:\ProgramData\PoisAV", USER, "D:AI(A;ID;FA;;;WD)");
        j.reparse = true;
        assert!(matches!(
            decide_data_dir(Some(&j), &[]),
            DataDirAction::MoveAside { .. }
        ));
        j.owner = Some("BA".into());
        assert!(matches!(
            decide_data_dir(Some(&j), &[]),
            DataDirAction::Refuse { .. }
        ));
    }

    #[test]
    fn contents_planted_by_a_user_move_the_folder_aside() {
        let top = admin_dir(r"C:\ProgramData\PoisAV");
        // Owned by a user.
        let planted = inherited(r"C:\ProgramData\PoisAV\config.toml", USER);
        assert!(matches!(
            decide_data_dir(Some(&top), &[planted]),
            DataDirAction::MoveAside { .. }
        ));
        // Owned by Administrators (an older version took ownership) but with its
        // own protected DACL still letting Users in.
        let kept = entry(
            r"C:\ProgramData\PoisAV\config.toml",
            "BA",
            "D:PAI(A;;FA;;;BU)(A;;FA;;;BA)",
        );
        assert!(matches!(
            decide_data_dir(Some(&top), &[kept]),
            DataDirAction::MoveAside { .. }
        ));
        // Unreadable.
        let mut hidden = inherited(r"C:\ProgramData\PoisAV\Quarantine", "BA");
        hidden.dacl = None;
        assert!(matches!(
            decide_data_dir(Some(&top), &[hidden]),
            DataDirAction::MoveAside { .. }
        ));
    }

    #[test]
    fn an_explicit_grant_to_others_moves_the_folder_aside_even_unprotected() {
        let top = admin_dir(r"C:\ProgramData\PoisAV");
        // Not protected, but with its own entry for Everyone on top of the
        // inherited ones.
        let file = entry(
            r"C:\ProgramData\PoisAV\config.toml",
            "BA",
            "D:AI(A;;FA;;;WD)(A;ID;FA;;;SY)(A;ID;FA;;;BA)",
        );
        assert!(matches!(
            decide_data_dir(Some(&top), &[file]),
            DataDirAction::MoveAside { .. }
        ));
    }

    #[test]
    fn a_folder_others_can_write_to_is_moved_aside() {
        // Created by an administrator, but inheriting C:\ProgramData's
        // permissions, which let users create files in it.
        let top = entry(
            r"C:\ProgramData\PoisAV",
            "BA",
            "D:AI(A;OICIID;FA;;;SY)(A;OICIID;FA;;;BA)(A;OICIIOID;GA;;;CO)(A;OICIID;0x1200a9;;;BU)(A;CIID;DCLCRPCR;;;BU)",
        );
        assert!(matches!(
            decide_data_dir(Some(&top), &[]),
            DataDirAction::MoveAside { .. }
        ));
    }

    #[test]
    fn an_admin_junction_inside_is_refused() {
        let top = admin_dir(r"C:\ProgramData\PoisAV");
        let mut j = inherited(r"C:\ProgramData\PoisAV\Quarantine", "BA");
        j.reparse = true;
        assert!(matches!(
            decide_data_dir(Some(&top), &[j]),
            DataDirAction::Refuse { .. }
        ));
    }

    #[test]
    fn an_admin_owned_tree_is_hardened_in_place() {
        let top = admin_dir(r"C:\ProgramData\PoisAV");
        let inside = [
            inherited(r"C:\ProgramData\PoisAV\config.toml", "BA"),
            inherited(r"C:\ProgramData\PoisAV\Logs", "SY"),
            // An explicit admin-only DACL is fine; it gets reset to inherit.
            entry(
                r"C:\ProgramData\PoisAV\Quarantine",
                "SY",
                "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)",
            ),
        ];
        assert_eq!(decide_data_dir(Some(&top), &inside), DataDirAction::Harden);
    }

    #[test]
    fn config_is_trusted_only_in_an_admin_only_folder() {
        let dir = admin_dir(r"C:\ProgramData\PoisAV");
        let file = inherited(r"C:\ProgramData\PoisAV\config.toml", "BA");
        assert_eq!(config_trust_problem(&dir, Some(&file)), None);
        assert_eq!(config_trust_problem(&dir, None), None, "no file: defaults");

        let open_dir = entry(
            r"C:\ProgramData\PoisAV",
            "BA",
            "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;BU)",
        );
        assert!(config_trust_problem(&open_dir, Some(&file)).is_some());
        let user_dir = entry(r"C:\ProgramData\PoisAV", USER, DATA_DIR_SDDL);
        assert!(config_trust_problem(&user_dir, Some(&file)).is_some());

        let user_file = inherited(r"C:\ProgramData\PoisAV\config.toml", USER);
        assert!(config_trust_problem(&dir, Some(&user_file)).is_some());
        let open_file = entry(
            r"C:\ProgramData\PoisAV\config.toml",
            "BA",
            "D:PAI(A;;FA;;;BU)(A;;FA;;;BA)",
        );
        assert!(config_trust_problem(&dir, Some(&open_file)).is_some());
        let mut link = file.clone();
        link.reparse = true;
        assert!(config_trust_problem(&dir, Some(&link)).is_some());
    }

    #[cfg(windows)]
    #[test]
    fn the_sddl_converts_to_a_real_descriptor() {
        crate::pipe::SecurityDescriptor::from_sddl(DATA_DIR_SDDL).unwrap();
    }
}

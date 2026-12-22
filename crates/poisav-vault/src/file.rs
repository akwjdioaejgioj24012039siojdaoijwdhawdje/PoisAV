//! Opening, deleting and creating files without being redirected.
//!
//! The vault runs as SYSTEM but works on files in folders an ordinary user can
//! change. Between the moment a path is chosen and the moment it is used, the user
//! could swap a folder for a junction and make SYSTEM read, delete or write a file
//! somewhere else. So every file is opened once, without following a link, its
//! real location is checked against the expected one, and everything after that
//! (reading, writing, deleting, renaming) goes through handles.
//!
//! Only reparse points that redirect a path (junctions, symbolic links and other
//! "name surrogates") are refused. Others, such as OneDrive placeholders or
//! deduplicated files, are ordinary files and folders for this purpose.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};

use crate::{io, OriginalStatus, VaultError};

fn refused(path: &Path, reason: impl Into<String>) -> VaultError {
    VaultError::Unsafe {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

/// A file opened for quarantine. Its location was checked when it was opened, and
/// while it is open it can't be renamed or replaced.
pub(crate) struct Original {
    file: File,
    path: PathBuf,
    /// `None` if the handle may delete the file, otherwise why it can't.
    no_delete: Option<String>,
}

impl Original {
    /// The whole contents.
    pub(crate) fn read_all(&mut self, path: &Path) -> Result<Vec<u8>, VaultError> {
        let mut data = Vec::new();
        self.file.read_to_end(&mut data).map_err(io(path))?;
        Ok(data)
    }

    /// Deletes the file this handle refers to (not whatever the path names now).
    pub(crate) fn delete(self) -> OriginalStatus {
        if let Some(error) = self.no_delete {
            return OriginalStatus::Remains { error };
        }
        match sys::delete_by_handle(&self.file, &self.path) {
            Ok(()) => OriginalStatus::Deleted,
            Err(error) => OriginalStatus::Remains { error },
        }
    }
}

/// Opens `path` for quarantine. Refuses a link, a folder, or a file whose real
/// location is not `path` (a folder on the way was swapped for a junction). If
/// the file can be read but not deleted (in use, or permissions), it is opened
/// read-only and [`Original::delete`] says why it stays.
pub(crate) fn open_original(path: &Path) -> Result<Original, VaultError> {
    let (file, no_delete) = sys::open_existing(path)?;
    check_opened(&file, path)?;
    Ok(Original {
        file,
        path: path.to_path_buf(),
        no_delete,
    })
}

/// The folder a restored file goes into. A drive or share root is fine.
pub(crate) fn restore_parent(target: &Path) -> Result<&Path, VaultError> {
    match (target.parent(), target.file_name()) {
        (Some(parent), Some(_)) => Ok(parent),
        _ => Err(refused(target, "not a file path")),
    }
}

/// A restored file being written next to its target under a temporary name.
/// Nothing at the target changes until [`Staged::commit`].
pub(crate) struct Staged {
    file: File,
    temp: PathBuf,
    dir: sys::Dir,
    name: std::ffi::OsString,
}

impl Staged {
    /// Writes `data`, then reads it back.
    pub(crate) fn write_and_read_back(&mut self, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        let path = self.temp.clone();
        self.file.write_all(data).map_err(io(&path))?;
        self.file.sync_all().map_err(io(&path))?;
        self.file.seek(SeekFrom::Start(0)).map_err(io(&path))?;
        let mut back = Vec::with_capacity(data.len());
        self.file.read_to_end(&mut back).map_err(io(&path))?;
        Ok(back)
    }

    /// Gives the file its real name, in the folder that was checked, replacing an
    /// existing file only if `replace`. On failure the temporary file is removed
    /// and whatever was at the target is untouched.
    pub(crate) fn commit(self, target: &Path, replace: bool) -> Result<(), VaultError> {
        match sys::rename_into(&self.file, &self.dir, &self.name, replace) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = sys::delete_by_handle(&self.file, &self.temp);
                Err(if e.kind() == std::io::ErrorKind::AlreadyExists {
                    VaultError::Exists(target.to_path_buf())
                } else {
                    io(target)(e)
                })
            }
        }
    }

    /// Removes the temporary file.
    pub(crate) fn discard(self) {
        let _ = sys::delete_by_handle(&self.file, &self.temp);
    }
}

/// Prepares a restore to `target`. Refuses if any existing folder on the way is
/// a junction or link, creating missing folders one at a time and checking each.
/// The folder is then held open so it can't be renamed or swapped, and a new
/// temporary file is created in it and checked to really be there.
pub(crate) fn stage_restore(target: &Path, force: bool) -> Result<Staged, VaultError> {
    let target = std::path::absolute(target).map_err(io(target))?;
    if target
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(refused(&target, "the path contains `.` or `..`"));
    }
    let parent = restore_parent(&target)?;
    let name = target.file_name().unwrap_or_default().to_os_string();
    ensure_folders(parent)?;
    let dir = sys::Dir::open(parent, true).map_err(io(parent))?;
    if dir.redirects {
        return Err(refused(parent, "this folder is a junction or link"));
    }
    let real = dir.final_path().map_err(io(parent))?;
    if !same_path(&real, &sys::long_path(parent)) {
        return Err(refused(
            parent,
            format!(
                "it really is {}; a folder on the way was redirected",
                real.display()
            ),
        ));
    }
    if !force && std::fs::symlink_metadata(&target).is_ok() {
        return Err(VaultError::Exists(target));
    }
    let mut rnd = [0u8; 4];
    aes_gcm::aead::rand_core::RngCore::fill_bytes(&mut aes_gcm::aead::OsRng, &mut rnd);
    let temp = parent.join(format!(
        ".{}.poisav-restore-{}",
        name.to_string_lossy(),
        hex::encode(rnd)
    ));
    let file = sys::create_new(&temp)?;
    if let Err(e) = check_opened(&file, &temp) {
        // We made this file, wherever it ended up; take it away again.
        let _ = sys::delete_by_handle(&file, &temp);
        return Err(e);
    }
    Ok(Staged {
        file,
        temp,
        dir,
        name,
    })
}

/// Writes a copy of `source` to `target`, with the same protection against
/// redirected folders as a restore from the vault. A file that is already there is
/// not overwritten: it is renamed by adding `aside` to its name (and a number, if
/// that name is taken), and its new path is returned.
///
/// The copy appears under its real name only when it is complete. If that fails, the
/// old file gets its name back.
pub fn put_back(
    source: &mut impl Read,
    modified: Option<std::time::SystemTime>,
    target: &Path,
    aside: &str,
) -> Result<Option<PathBuf>, VaultError> {
    let target = std::path::absolute(target).map_err(io(target))?;
    let mut staged = stage_restore(&target, true)?;
    let written = std::io::copy(source, &mut staged.file)
        .and_then(|_| modified.map_or(Ok(()), |m| staged.file.set_modified(m)))
        .and_then(|()| staged.file.sync_all());
    if let Err(e) = written {
        let error = io(&staged.temp)(e);
        staged.discard();
        return Err(error);
    }
    let moved = match move_aside(&target, &staged, aside) {
        Ok(m) => m,
        Err(e) => {
            staged.discard();
            return Err(e);
        }
    };
    let Some((old, new_name)) = moved else {
        staged.commit(&target, false)?;
        return Ok(None);
    };
    let dir = sys::Dir::open(restore_parent(&target)?, true).map_err(io(&target))?;
    let name = staged.name.clone();
    if let Err(e) = staged.commit(&target, false) {
        let _ = sys::rename_into(&old.file, &dir, &name, false);
        return Err(e);
    }
    Ok(Some(target.with_file_name(new_name)))
}

/// Renames the file at `target`, if there is one, inside the checked folder.
fn move_aside(
    target: &Path,
    staged: &Staged,
    aside: &str,
) -> Result<Option<(Original, std::ffi::OsString)>, VaultError> {
    if std::fs::symlink_metadata(target).is_err() {
        return Ok(None);
    }
    let old = open_original(target)?;
    if let Some(why) = &old.no_delete {
        return Err(refused(
            target,
            format!("the damaged file is in use: {why}"),
        ));
    }
    for n in 1..100 {
        let mut name = staged.name.clone();
        name.push(aside);
        if n > 1 {
            name.push(format!("-{n}"));
        }
        match sys::rename_into(&old.file, &staged.dir, &name, false) {
            Ok(()) => return Ok(Some((old, name))),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(io(target)(e)),
        }
    }
    Err(VaultError::Exists(target.to_path_buf()))
}

/// Every existing folder from the root down to `dir` must be a plain folder.
/// Missing ones are created, one level at a time, and checked once made.
fn ensure_folders(dir: &Path) -> Result<(), VaultError> {
    let mut chain: Vec<&Path> = dir.ancestors().collect();
    chain.reverse();
    for folder in chain {
        if folder.parent().is_none() {
            continue; // the drive or share root
        }
        match std::fs::symlink_metadata(folder) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                match std::fs::create_dir(folder) {
                    Ok(()) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => return Err(io(folder)(e)),
                }
            }
            Err(e) => return Err(io(folder)(e)),
        }
        let d = sys::Dir::open(folder, false).map_err(io(folder))?;
        if d.redirects {
            return Err(refused(
                folder,
                "this folder is a junction or link, so the destination can't be trusted",
            ));
        }
    }
    Ok(())
}

/// The open file must be a plain file (not a redirecting link) whose real path
/// is `expected`.
fn check_opened(file: &File, expected: &Path) -> Result<(), VaultError> {
    if sys::redirects(file).map_err(io(expected))? {
        return Err(refused(expected, "the file is a link"));
    }
    let meta = file.metadata().map_err(io(expected))?;
    if !meta.is_file() {
        return Err(refused(expected, "not a regular file"));
    }
    let actual = sys::final_path(file, expected).map_err(io(expected))?;
    let wanted = sys::long_path(expected);
    if !same_path(&actual, &wanted) {
        return Err(refused(
            expected,
            format!(
                "it really is {}; a folder on the way was redirected",
                actual.display()
            ),
        ));
    }
    Ok(())
}

/// Compares two Windows paths, ignoring case, `\\?\` prefixes and trailing
/// separators.
pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    match (comparable(a), comparable(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

fn comparable(p: &Path) -> Option<String> {
    let s = p.to_str()?.replace('/', "\\");
    let s = if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        s
    };
    Some(s.trim_end_matches('\\').to_lowercase())
}

#[cfg(windows)]
mod sys {
    use std::ffi::OsStr;
    use std::fs::File;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::{Path, PathBuf};

    use windows::core::HSTRING;
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, FileAttributeTagInfo, FileDispositionInfo, FileDispositionInfoEx,
        GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetLongPathNameW,
        SetFileInformationByHandle, CREATE_NEW, DELETE, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_ATTRIBUTE_TAG_INFO, FILE_CREATION_DISPOSITION, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE, FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
        FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_DISPOSITION_INFO_EX_FLAGS,
        FILE_FLAGS_AND_ATTRIBUTES, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_NAME_NORMALIZED, FILE_RENAME_INFO, FILE_SHARE_DELETE, FILE_SHARE_MODE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, GETFINALPATHNAMEBYHANDLE_FLAGS, OPEN_EXISTING,
        VOLUME_NAME_DOS,
    };

    use crate::{io, VaultError};

    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_READ_ATTRIBUTES: u32 = 0x80;
    /// List, add files, traverse, synchronize: enough to be the folder a file is
    /// renamed into.
    const DIR_ACCESS: u32 = 0x1 | 0x2 | 0x20 | FILE_READ_ATTRIBUTES | 0x10_0000;
    /// `FileRenameInformation` in `FILE_INFORMATION_CLASS`.
    const FILE_RENAME_INFORMATION_CLASS: u32 = 10;

    #[link(name = "ntdll", kind = "raw-dylib")]
    extern "system" {
        fn NtSetInformationFile(
            file: *mut core::ffi::c_void,
            io_status: *mut core::ffi::c_void,
            info: *const core::ffi::c_void,
            length: u32,
            class: u32,
        ) -> i32;
        fn RtlNtStatusToDosError(status: i32) -> u32;
    }

    /// Set in reparse tags that redirect a path (junctions, symbolic links).
    const NAME_SURROGATE: u32 = 0x2000_0000;

    fn create(
        path: &Path,
        access: u32,
        share: FILE_SHARE_MODE,
        disposition: FILE_CREATION_DISPOSITION,
        extra: FILE_FLAGS_AND_ATTRIBUTES,
    ) -> std::io::Result<File> {
        // SAFETY: plain call with a valid path string; the handle is owned by the
        // returned File and closed when it drops.
        unsafe {
            let h = CreateFileW(
                &HSTRING::from(path.as_os_str()),
                access,
                share,
                None,
                disposition,
                FILE_FLAG_OPEN_REPARSE_POINT | extra,
                None,
            )
            .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
            Ok(File::from_raw_handle(h.0))
        }
    }

    fn handle(file: &File) -> HANDLE {
        HANDLE(file.as_raw_handle())
    }

    /// Opens an existing file without following a link. Asks for delete access
    /// and lets others only read. If that is refused (someone holds it open
    /// without delete sharing, or permissions don't allow deleting), opens it
    /// read-only and says why it can't be deleted.
    pub(super) fn open_existing(path: &Path) -> Result<(File, Option<String>), VaultError> {
        let none = FILE_FLAGS_AND_ATTRIBUTES(0);
        match create(
            path,
            GENERIC_READ | DELETE.0,
            FILE_SHARE_READ,
            OPEN_EXISTING,
            none,
        ) {
            Ok(f) => Ok((f, None)),
            Err(e)
                if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION.0 as i32)
                    || e.raw_os_error() == Some(ERROR_ACCESS_DENIED.0 as i32) =>
            {
                let f = create(
                    path,
                    GENERIC_READ,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    OPEN_EXISTING,
                    none,
                )
                .map_err(io(path))?;
                Ok((f, Some(format!("it can't be deleted: {e}"))))
            }
            Err(e) => Err(io(path)(e)),
        }
    }

    /// Creates a new file (failing if anything is already there) without
    /// following a link.
    pub(super) fn create_new(path: &Path) -> Result<File, VaultError> {
        create(
            path,
            GENERIC_READ | GENERIC_WRITE | DELETE.0,
            FILE_SHARE_READ,
            CREATE_NEW,
            FILE_FLAGS_AND_ATTRIBUTES(0),
        )
        .map_err(io(path))
    }

    /// Deletes the file behind `file`. POSIX semantics remove the name at once
    /// even if others still have it open; read-only files are deleted too. File
    /// systems without those (FAT, exFAT, some network shares) get the plain
    /// delete.
    pub(super) fn delete_by_handle(file: &File, _path: &Path) -> Result<(), String> {
        let h = handle(file);
        let delete =
            FILE_DISPOSITION_FLAG_DELETE.0 | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE.0;
        let mut last = String::new();
        for flags in [delete | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS.0, delete] {
            let info = FILE_DISPOSITION_INFO_EX {
                Flags: FILE_DISPOSITION_INFO_EX_FLAGS(flags),
            };
            // SAFETY: valid handle opened with DELETE; info lives across the call.
            let r = unsafe {
                SetFileInformationByHandle(
                    h,
                    FileDispositionInfoEx,
                    (&info as *const FILE_DISPOSITION_INFO_EX).cast(),
                    std::mem::size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
                )
            };
            match r {
                Ok(()) => return Ok(()),
                Err(e) => last = e.message(),
            }
        }
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        // SAFETY: as above.
        unsafe {
            SetFileInformationByHandle(
                h,
                FileDispositionInfo,
                (&info as *const FILE_DISPOSITION_INFO).cast(),
                std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
            )
        }
        .map_err(|e| format!("{last}; {}", e.message()))
    }

    fn tag_info(h: HANDLE) -> std::io::Result<FILE_ATTRIBUTE_TAG_INFO> {
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: valid handle; the buffer is the struct the class expects.
        unsafe {
            GetFileInformationByHandleEx(
                h,
                FileAttributeTagInfo,
                (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                std::mem::size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        }
        .map_err(|e| std::io::Error::from_raw_os_error(e.code().0 & 0xFFFF))?;
        Ok(info)
    }

    /// Whether the open entry is a reparse point that redirects a path.
    pub(super) fn redirects(file: &File) -> std::io::Result<bool> {
        let info = tag_info(handle(file))?;
        Ok(info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0
            && info.ReparseTag & NAME_SURROGATE != 0)
    }

    /// A folder held open: while it is, it can't be renamed, deleted or replaced.
    pub(super) struct Dir {
        file: File,
        pub(super) redirects: bool,
    }

    impl Dir {
        /// `add`: open it to add files to (the restore folder); otherwise only to
        /// look at it (folders higher up).
        pub(super) fn open(path: &Path, add: bool) -> std::io::Result<Dir> {
            let file = create(
                path,
                if add {
                    DIR_ACCESS
                } else {
                    FILE_READ_ATTRIBUTES | 0x10_0000
                },
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
            )?;
            let redirects = redirects(&file)?;
            Ok(Dir { file, redirects })
        }

        pub(super) fn final_path(&self) -> std::io::Result<PathBuf> {
            final_path(&self.file, Path::new(""))
        }
    }

    /// Renames `file` to `name` inside `dir`, by handle, so the name is resolved
    /// in that folder and not through whatever its path leads to now.
    pub(super) fn rename_into(
        file: &File,
        dir: &Dir,
        name: &OsStr,
        replace: bool,
    ) -> std::io::Result<()> {
        let wide: Vec<u16> = name.encode_wide().collect();
        // Windows wants the whole struct plus the name, with room for a zero.
        let size = std::mem::size_of::<FILE_RENAME_INFO>() + wide.len() * 2;
        // u64 storage keeps the struct aligned.
        let mut buf = vec![0u64; size.div_ceil(8)];
        let info = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        // SAFETY: `buf` is zeroed, aligned and big enough for the header plus the
        // name and a terminating zero.
        unsafe {
            (*info).Anonymous.ReplaceIfExists = replace;
            (*info).RootDirectory = handle(&dir.file);
            (*info).FileNameLength = (wide.len() * 2) as u32;
            std::ptr::copy_nonoverlapping(
                wide.as_ptr(),
                std::ptr::addr_of_mut!((*info).FileName).cast::<u16>(),
                wide.len(),
            );
            // kernel32's SetFileInformationByHandle refuses a relative name with a
            // RootDirectory; the native call it wraps takes it, with the same
            // struct layout (FILE_RENAME_INFORMATION).
            let mut iosb = [0usize; 2];
            let status = NtSetInformationFile(
                handle(file).0,
                iosb.as_mut_ptr().cast(),
                info.cast_const().cast(),
                size as u32,
                FILE_RENAME_INFORMATION_CLASS,
            );
            if status >= 0 {
                Ok(())
            } else {
                Err(std::io::Error::from_raw_os_error(
                    RtlNtStatusToDosError(status) as i32,
                ))
            }
        }
    }

    /// Where the open file really is.
    pub(super) fn final_path(file: &File, _expected: &Path) -> std::io::Result<PathBuf> {
        let h = handle(file);
        let mut buf = vec![0u16; 1024];
        loop {
            // SAFETY: valid handle; the buffer length is passed with the slice.
            let n = unsafe {
                GetFinalPathNameByHandleW(
                    h,
                    &mut buf,
                    GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
                )
            } as usize;
            if n == 0 {
                return Err(std::io::Error::last_os_error());
            }
            if n < buf.len() {
                return Ok(PathBuf::from(String::from_utf16_lossy(&buf[..n])));
            }
            buf.resize(n + 1, 0);
        }
    }

    /// `path` with any 8.3 short names expanded. Junctions are not resolved, so a
    /// redirected folder still shows up as a mismatch against `final_path`.
    pub(super) fn long_path(path: &Path) -> PathBuf {
        let wide = HSTRING::from(path.as_os_str());
        let mut buf = vec![0u16; 1024];
        loop {
            // SAFETY: valid string; the buffer length is passed with the slice.
            let n = unsafe { GetLongPathNameW(&wide, Some(&mut buf)) } as usize;
            if n == 0 {
                return path.to_path_buf();
            }
            if n < buf.len() {
                return PathBuf::from(String::from_utf16_lossy(&buf[..n]));
            }
            buf.resize(n + 1, 0);
        }
    }
}

#[cfg(not(windows))]
mod sys {
    //! Best effort elsewhere: PoisAV only runs on Windows; this keeps the crate
    //! building and its unit tests running on other systems.
    use std::ffi::OsStr;
    use std::fs::{File, OpenOptions};
    use std::path::{Path, PathBuf};

    use crate::{io, VaultError};

    pub(super) fn open_existing(path: &Path) -> Result<(File, Option<String>), VaultError> {
        if std::fs::symlink_metadata(path)
            .map_err(io(path))?
            .file_type()
            .is_symlink()
        {
            return Err(super::refused(path, "the file is a link"));
        }
        Ok((File::open(path).map_err(io(path))?, None))
    }

    pub(super) fn create_new(path: &Path) -> Result<File, VaultError> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(io(path))
    }

    pub(super) fn delete_by_handle(_file: &File, path: &Path) -> Result<(), String> {
        std::fs::remove_file(path).map_err(|e| e.to_string())
    }

    pub(super) fn redirects(_file: &File) -> std::io::Result<bool> {
        Ok(false)
    }

    pub(super) struct Dir {
        path: PathBuf,
        pub(super) redirects: bool,
    }

    impl Dir {
        pub(super) fn open(path: &Path, _add: bool) -> std::io::Result<Dir> {
            let redirects = std::fs::symlink_metadata(path)?.file_type().is_symlink();
            Ok(Dir {
                path: path.to_path_buf(),
                redirects,
            })
        }

        pub(super) fn final_path(&self) -> std::io::Result<PathBuf> {
            std::fs::canonicalize(&self.path)
        }
    }

    pub(super) fn rename_into(
        _file: &File,
        _dir: &Dir,
        _name: &OsStr,
        _replace: bool,
    ) -> std::io::Result<()> {
        Err(std::io::Error::other("only supported on Windows"))
    }

    pub(super) fn final_path(_file: &File, expected: &Path) -> std::io::Result<PathBuf> {
        std::fs::canonicalize(expected)
    }

    pub(super) fn long_path(path: &Path) -> PathBuf {
        let parent = path.parent().and_then(|p| std::fs::canonicalize(p).ok());
        match (parent, path.file_name()) {
            (Some(p), Some(n)) => p.join(n),
            _ => path.to_path_buf(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_path_ignores_case_prefixes_and_trailing_separators() {
        assert!(same_path(
            Path::new(r"\\?\C:\Users\X\Downloads\evil.exe"),
            Path::new(r"c:\users\x\downloads\EVIL.EXE")
        ));
        assert!(same_path(
            Path::new(r"\\?\UNC\server\share\a.exe"),
            Path::new(r"\\server\share\a.exe")
        ));
        assert!(same_path(Path::new(r"C:\a\"), Path::new(r"C:\a")));
        assert!(!same_path(
            Path::new(r"\\?\C:\Windows\System32\evil.exe"),
            Path::new(r"C:\Users\x\Downloads\evil.exe")
        ));
    }

    #[test]
    fn a_file_at_the_root_of_a_drive_has_a_folder() {
        assert_eq!(
            restore_parent(Path::new(r"E:\setup.exe")).unwrap(),
            Path::new(r"E:\")
        );
        assert_eq!(
            restore_parent(Path::new(r"\\server\share\a.exe")).unwrap(),
            Path::new(r"\\server\share\")
        );
        assert!(restore_parent(Path::new(r"E:\")).is_err());
    }
}

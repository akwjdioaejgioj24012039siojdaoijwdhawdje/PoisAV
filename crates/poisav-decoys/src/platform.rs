//! Platform-specific bits, kept in one place.
//!
//! On Windows this sets file times (including creation time), marks decoys as not
//! content-indexed and looks up the user's known folders. On other systems it only
//! sets the modified time, so the crate still builds and tests anywhere.

use std::fs::{File, FileTimes};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::error::{DecoyError, Result};

/// Backdates a decoy and applies the attributes it should have.
pub fn apply_file_metadata(path: &Path, created: SystemTime, modified: SystemTime) -> Result<()> {
    let file = File::options()
        .write(true)
        .open(path)
        .map_err(|e| DecoyError::io("opening decoy to set times on", path, e))?;
    let times = FileTimes::new()
        .set_accessed(modified)
        .set_modified(modified);
    #[cfg(windows)]
    let times = {
        use std::os::windows::fs::FileTimesExt;
        // On Windows, std applies these with SetFileTime, including the creation time.
        times.set_created(created)
    };
    #[cfg(not(windows))]
    let _ = created;
    file.set_times(times)
        .map_err(|e| DecoyError::io("setting times on", path, e))?;
    drop(file);
    imp::mark_not_content_indexed(path)
}

/// The user's Documents, Desktop and Pictures folders.
///
/// The planting API never calls this itself; callers pass directories explicitly.
pub fn user_target_folders() -> Result<Vec<PathBuf>> {
    imp::user_target_folders()
}

#[cfg(windows)]
mod imp {
    use std::path::{Path, PathBuf};

    use windows::core::{GUID, HSTRING};
    use windows::Win32::Storage::FileSystem::{
        GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED,
        FILE_FLAGS_AND_ATTRIBUTES, INVALID_FILE_ATTRIBUTES,
    };
    use windows::Win32::System::Com::CoTaskMemFree;
    use windows::Win32::UI::Shell::{
        FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_Pictures, SHGetKnownFolderPath,
        KF_FLAG_DEFAULT,
    };

    use crate::error::{DecoyError, Result};

    pub fn mark_not_content_indexed(path: &Path) -> Result<()> {
        let wide = HSTRING::from(path.as_os_str());
        // SAFETY: `wide` is a valid NUL-terminated wide string for the whole call.
        let current = unsafe { GetFileAttributesW(&wide) };
        if current == INVALID_FILE_ATTRIBUTES {
            return Err(DecoyError::Platform {
                call: "GetFileAttributesW",
                message: windows::core::Error::from_thread().message(),
            });
        }
        let wanted = FILE_FLAGS_AND_ATTRIBUTES(current | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0);
        // SAFETY: as above.
        unsafe { SetFileAttributesW(&wide, wanted) }.map_err(|e| DecoyError::Platform {
            call: "SetFileAttributesW",
            message: e.message(),
        })
    }

    pub fn user_target_folders() -> Result<Vec<PathBuf>> {
        [FOLDERID_Documents, FOLDERID_Desktop, FOLDERID_Pictures]
            .iter()
            .map(known_folder)
            .collect()
    }

    fn known_folder(id: &GUID) -> Result<PathBuf> {
        // SAFETY: `id` points to a valid GUID and no access token is passed.
        let raw = unsafe { SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None) }.map_err(|e| {
            DecoyError::Platform {
                call: "SHGetKnownFolderPath",
                message: e.message(),
            }
        })?;
        // SAFETY: on success `raw` is a NUL-terminated string that must be freed with
        // CoTaskMemFree exactly once, after we have copied it.
        let text = unsafe { raw.to_string() };
        unsafe { CoTaskMemFree(Some(raw.0 as *const _)) };
        text.map(PathBuf::from).map_err(|e| DecoyError::Platform {
            call: "SHGetKnownFolderPath",
            message: e.to_string(),
        })
    }
}

#[cfg(not(windows))]
mod imp {
    use std::path::{Path, PathBuf};

    use crate::error::Result;

    pub fn mark_not_content_indexed(_path: &Path) -> Result<()> {
        Ok(())
    }

    pub fn user_target_folders() -> Result<Vec<PathBuf>> {
        Ok(Vec::new())
    }
}

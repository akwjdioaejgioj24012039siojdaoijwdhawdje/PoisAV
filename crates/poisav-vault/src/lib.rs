//! The quarantine vault: an encrypted store for programs PoisAV has killed.
//!
//! A quarantined file is encrypted with AES-256-GCM and moved into the vault as an
//! inert `.pvq` blob, next to a JSON record of where it came from. The original is
//! deleted only after the blob has been read back, decrypted and hash-checked. The
//! vault key is generated once and stored beside the vault, wrapped with Windows
//! DPAPI. Items can be listed, restored (hash-checked again) or deleted for good.
//!
//! See `docs/vault.md`.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::rand_core::RngCore;
use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod file;
pub mod key;
#[cfg(windows)]
mod win;

pub use file::put_back;
pub use key::{Dpapi, KeyProtector, Scope};

/// Every blob starts with this, so it is recognisably not an executable (which
/// would start with `MZ`) and old formats can be told apart later.
pub const MAGIC: &[u8; 8] = b"PoisAVq1";
/// Extension of encrypted blobs.
pub const BLOB_EXTENSION: &str = "pvq";
const NONCE_LEN: usize = 12;
/// The wrapped key file every vault folder holds.
pub const KEY_FILE: &str = "vault.key";
const ITEMS_DIR: &str = "items";

/// Something went wrong in the vault.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    /// Reading or writing a file failed.
    #[error("{path}: {source}")]
    Io {
        /// The file.
        path: PathBuf,
        /// What went wrong.
        source: std::io::Error,
    },
    /// The vault key couldn't be created, stored or unwrapped.
    #[error("vault key: {0}")]
    Key(String),
    /// Decryption failed: the blob was changed, or this is the wrong key.
    #[error(
        "item {0} could not be decrypted: the blob was tampered with, or the vault key is wrong"
    )]
    Decrypt(String),
    /// The blob isn't a PoisAV quarantine blob.
    #[error("item {0} is not a valid quarantine blob")]
    BadBlob(String),
    /// Contents don't match the recorded SHA-256.
    #[error("{0}: contents don't match the recorded SHA-256")]
    HashMismatch(String),
    /// No such item.
    #[error("no quarantined item with id {0}")]
    NotFound(String),
    /// The path was refused because it could lead somewhere else (a junction,
    /// link or redirected folder).
    #[error("{path}: refused: {reason}")]
    Unsafe {
        /// The path.
        path: PathBuf,
        /// Why.
        reason: String,
    },
    /// Restore target exists and `force` wasn't given.
    #[error("{0} already exists (use --force to overwrite)")]
    Exists(PathBuf),
    /// Metadata couldn't be read or written.
    #[error("item metadata: {0}")]
    Json(#[from] serde_json::Error),
}

fn io(path: &Path) -> impl FnOnce(std::io::Error) -> VaultError + '_ {
    move |source| VaultError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// What happened to the original file after it was encrypted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OriginalStatus {
    /// Deleted.
    Deleted,
    /// Scheduled for deletion at the next restart. Only older versions did
    /// this (it could be redirected); kept so their records still load.
    DeleteAtReboot {
        /// Why it couldn't be deleted straight away.
        error: String,
    },
    /// Couldn't be deleted at all; it is still there.
    Remains {
        /// Why.
        error: String,
    },
}

impl std::fmt::Display for OriginalStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OriginalStatus::Deleted => f.write_str("original deleted"),
            OriginalStatus::DeleteAtReboot { error } => {
                write!(
                    f,
                    "original in use ({error}); it will be deleted at restart"
                )
            }
            OriginalStatus::Remains { error } => {
                write!(
                    f,
                    "original could NOT be deleted ({error}); it is still there"
                )
            }
        }
    }
}

/// The record kept for each quarantined file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Item {
    /// Identifier, e.g. `1796196045008-3fa29c1b`.
    pub id: String,
    /// Where the file was.
    pub original_path: PathBuf,
    /// SHA-256 of the original contents, in hex.
    pub sha256: String,
    /// Size in bytes.
    pub size: u64,
    /// When it was quarantined, milliseconds since 1970.
    pub quarantined_at_unix_ms: u64,
    /// Why (from the response engine: process, evidence time, trust reasons).
    pub reason: String,
    /// What happened to the original.
    pub original: OriginalStatus,
}

/// An open vault.
pub struct Vault {
    dir: PathBuf,
    cipher: Aes256Gcm,
}

impl Vault {
    /// `%ProgramData%\PoisAV\Quarantine`.
    pub fn default_dir() -> PathBuf {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join(r"PoisAV\Quarantine")
    }

    /// Opens (or creates) the vault in `dir`. The key is read from `vault.key` and
    /// unwrapped with `protector`; if there is no key yet, a new random one is made
    /// and stored wrapped.
    pub fn open(dir: impl Into<PathBuf>, protector: &dyn KeyProtector) -> Result<Self, VaultError> {
        let dir = dir.into();
        std::fs::create_dir_all(dir.join(ITEMS_DIR)).map_err(io(&dir))?;
        let key_path = dir.join(KEY_FILE);
        let key = if key_path.exists() {
            let wrapped = std::fs::read(&key_path).map_err(io(&key_path))?;
            protector.unprotect(&wrapped)?
        } else {
            let key = Aes256Gcm::generate_key(OsRng);
            let wrapped = protector.protect(&key)?;
            write_atomic(&key_path, &wrapped)?;
            key.to_vec()
        };
        let key: [u8; 32] = key
            .try_into()
            .map_err(|_| VaultError::Key("stored key has the wrong length".into()))?;
        Ok(Self::with_key(dir, key))
    }

    /// A vault using `key` directly, without a key file. For tests.
    pub fn with_key(dir: impl Into<PathBuf>, key: [u8; 32]) -> Self {
        let dir = dir.into();
        let _ = std::fs::create_dir_all(dir.join(ITEMS_DIR));
        Vault {
            dir,
            cipher: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key)),
        }
    }

    /// The vault folder.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn blob_path(&self, id: &str) -> PathBuf {
        self.dir
            .join(ITEMS_DIR)
            .join(format!("{id}.{BLOB_EXTENSION}"))
    }

    fn meta_path(&self, id: &str) -> PathBuf {
        self.dir.join(ITEMS_DIR).join(format!("{id}.json"))
    }

    /// Encrypts `path` into the vault, checks the stored copy decrypts to the same
    /// bytes, then deletes the original.
    ///
    /// The original is opened once, without following links, and refused if it
    /// isn't really at `path` (a folder on the way was swapped for a junction).
    /// Reading and deleting both go through that handle, so the file can't be
    /// swapped in between.
    pub fn quarantine(&self, path: &Path, reason: &str) -> Result<Item, VaultError> {
        self.quarantine_if(path, None, reason)
    }

    /// Like [`quarantine`](Self::quarantine), but refuses a file whose contents don't
    /// have this SHA-256. It is then left alone.
    pub fn quarantine_exact(
        &self,
        path: &Path,
        sha256: &[u8; 32],
        reason: &str,
    ) -> Result<Item, VaultError> {
        self.quarantine_if(path, Some(sha256), reason)
    }

    fn quarantine_if(
        &self,
        path: &Path,
        expected: Option<&[u8; 32]>,
        reason: &str,
    ) -> Result<Item, VaultError> {
        let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
        let mut original = file::open_original(&path)?;
        let data = original.read_all(&path)?;
        let sha256 = hex::encode(Sha256::digest(&data));
        if expected.is_some_and(|e| hex::encode(e) != sha256) {
            return Err(VaultError::HashMismatch(path.display().to_string()));
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or_default();
        let mut rnd = [0u8; 4];
        OsRng.fill_bytes(&mut rnd);
        let id = format!("{now}-{}", hex::encode(rnd));

        // Encrypt, store, and read back before touching the original.
        let blob = self.encrypt(&id, &data)?;
        drop(data);
        let blob_path = self.blob_path(&id);
        write_atomic(&blob_path, &blob)?;
        let check = self.decrypt(&id).and_then(|bytes| {
            if hex::encode(Sha256::digest(&bytes)) == sha256 {
                Ok(())
            } else {
                Err(VaultError::HashMismatch(id.clone()))
            }
        });
        if let Err(e) = check {
            let _ = std::fs::remove_file(&blob_path);
            return Err(e);
        }

        let mut item = Item {
            id: id.clone(),
            original_path: path.clone(),
            sha256,
            size: blob.len().saturating_sub(MAGIC.len() + NONCE_LEN + 16) as u64,
            quarantined_at_unix_ms: now,
            reason: reason.to_string(),
            original: OriginalStatus::Remains {
                error: "not deleted yet".into(),
            },
        };
        // Record the item before deleting, so a crash can't lose track of it.
        self.write_meta(&item)?;
        item.original = original.delete();
        self.write_meta(&item)?;
        Ok(item)
    }

    fn encrypt(&self, id: &str, data: &[u8]) -> Result<Vec<u8>, VaultError> {
        let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
        let ct = self
            .cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: data,
                    aad: id.as_bytes(),
                },
            )
            .map_err(|_| VaultError::Key("encryption failed".into()))?;
        let mut out = Vec::with_capacity(MAGIC.len() + NONCE_LEN + ct.len());
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts an item into memory. Fails if the blob was changed (the GCM tag
    /// won't match) or the key is wrong. Doesn't check the recorded hash.
    pub fn decrypt(&self, id: &str) -> Result<Vec<u8>, VaultError> {
        check_id(id)?;
        let path = self.blob_path(id);
        if !path.exists() {
            return Err(VaultError::NotFound(id.into()));
        }
        let blob = std::fs::read(&path).map_err(io(&path))?;
        if blob.len() < MAGIC.len() + NONCE_LEN + 16 || &blob[..MAGIC.len()] != MAGIC {
            return Err(VaultError::BadBlob(id.into()));
        }
        let (nonce, ct) = blob[MAGIC.len()..].split_at(NONCE_LEN);
        self.cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ct,
                    // The id is authenticated too, so a blob can't be swapped
                    // under another item's record.
                    aad: id.as_bytes(),
                },
            )
            .map_err(|_| VaultError::Decrypt(id.into()))
    }

    fn write_meta(&self, item: &Item) -> Result<(), VaultError> {
        let json = serde_json::to_vec_pretty(item)?;
        write_atomic(&self.meta_path(&item.id), &json)
    }

    /// One item's record.
    pub fn get(&self, id: &str) -> Result<Item, VaultError> {
        check_id(id)?;
        let path = self.meta_path(id);
        if !path.exists() {
            return Err(VaultError::NotFound(id.into()));
        }
        let text = std::fs::read(&path).map_err(io(&path))?;
        Ok(serde_json::from_slice(&text)?)
    }

    /// Every item, oldest first.
    pub fn list(&self) -> Result<Vec<Item>, VaultError> {
        let dir = self.dir.join(ITEMS_DIR);
        let mut items = Vec::new();
        for entry in std::fs::read_dir(&dir).map_err(io(&dir))?.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "json") {
                let text = std::fs::read(&p).map_err(io(&p))?;
                items.push(serde_json::from_slice::<Item>(&text)?);
            }
        }
        items.sort_by(|a, b| {
            (a.quarantined_at_unix_ms, &a.id).cmp(&(b.quarantined_at_unix_ms, &b.id))
        });
        Ok(items)
    }

    /// Decrypts an item back to its original path, or to `to`. Refuses to replace
    /// an existing file unless `force`. The restored file is hash-checked, then
    /// the item leaves the vault.
    ///
    /// Refuses a target with a junction or link anywhere on its path, and checks
    /// the new file really landed at the target before writing to it.
    pub fn restore(&self, id: &str, to: Option<&Path>, force: bool) -> Result<PathBuf, VaultError> {
        let item = self.get(id)?;
        let data = self.decrypt(id)?;
        if hex::encode(Sha256::digest(&data)) != item.sha256 {
            return Err(VaultError::HashMismatch(id.into()));
        }
        let target = to
            .map(Path::to_path_buf)
            .unwrap_or(item.original_path.clone());
        let target = std::path::absolute(&target).map_err(io(&target))?;
        // Written under a temporary name first, so a failure never costs the
        // file that is already there.
        let mut staged = file::stage_restore(&target, force)?;
        let written = match staged.write_and_read_back(&data) {
            Ok(w) => w,
            Err(e) => {
                staged.discard();
                return Err(e);
            }
        };
        drop(data);
        if hex::encode(Sha256::digest(&written)) != item.sha256 {
            staged.discard();
            return Err(VaultError::HashMismatch(target.display().to_string()));
        }
        staged.commit(&target, force)?;
        self.remove_files(id)?;
        Ok(target)
    }

    /// Deletes an item for good.
    pub fn delete(&self, id: &str) -> Result<(), VaultError> {
        self.get(id)?;
        self.remove_files(id)
    }

    fn remove_files(&self, id: &str) -> Result<(), VaultError> {
        for p in [self.blob_path(id), self.meta_path(id)] {
            match std::fs::remove_file(&p) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(io(&p)(e)),
            }
        }
        Ok(())
    }
}

impl poisav_response::Quarantine for Vault {
    fn quarantine(&self, image: &Path, reason: &str) -> Result<String, String> {
        describe(Vault::quarantine(self, image, reason))
    }
    fn quarantine_exact(
        &self,
        file: &Path,
        sha256: &[u8; 32],
        reason: &str,
    ) -> Result<String, String> {
        let item =
            Vault::quarantine_exact(self, file, sha256, reason).map_err(|e| e.to_string())?;
        if let OriginalStatus::Remains { error } = &item.original {
            // The caller tries again. A copy per try would fill the vault.
            let _ = self.delete(&item.id);
            return Err(format!("the file is still there: {error}"));
        }
        describe(Ok(item))
    }
}

/// A file that could be copied but not deleted counts as a failure: it can still be
/// started.
fn describe(result: Result<Item, VaultError>) -> Result<String, String> {
    let item = result.map_err(|e| e.to_string())?;
    let what = format!(
        "{} as item {} ({})",
        item.original_path.display(),
        item.id,
        item.original
    );
    match item.original {
        OriginalStatus::Remains { .. } => Err(format!("only copied {what}")),
        _ => Ok(format!("quarantined {what}")),
    }
}

/// Ids are generated by the vault: digits, `-` and hex. Anything else (such as
/// `..\`) is refused so an id can't point outside the vault.
fn check_id(id: &str) -> Result<(), VaultError> {
    if !id.is_empty() && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
        Ok(())
    } else {
        Err(VaultError::NotFound(id.into()))
    }
}

/// Writes to a temporary file next to `path`, then renames it into place, so a
/// crash never leaves a half-written file under the real name.
fn write_atomic(path: &Path, data: &[u8]) -> Result<(), VaultError> {
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    std::fs::write(&tmp, data).map_err(io(&tmp))?;
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io(path)(e)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(dir: &Path) -> Vault {
        Vault::with_key(dir.join("vault"), [7u8; 32])
    }

    fn sample(dir: &Path) -> (PathBuf, Vec<u8>) {
        let path = dir.join("evil.exe");
        let mut data = b"MZ\x90\x00".to_vec();
        for i in 0..5000u32 {
            data.extend_from_slice(b"THIS-IS-THE-ORIGINAL-PAYLOAD-");
            data.extend_from_slice(&i.to_le_bytes());
        }
        std::fs::write(&path, &data).unwrap();
        (path, data)
    }

    #[test]
    fn round_trip_restores_byte_for_byte() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let (path, data) = sample(dir.path());
        let item = v.quarantine(&path, "test").unwrap();
        assert_eq!(item.original, OriginalStatus::Deleted);
        assert!(!path.exists());
        assert_eq!(item.size, data.len() as u64);
        assert_eq!(item.sha256, hex::encode(Sha256::digest(&data)));

        let restored = v.restore(&item.id, None, false).unwrap();
        assert_eq!(restored, path);
        assert_eq!(std::fs::read(&path).unwrap(), data);
        // Restored items leave the vault.
        assert!(v.list().unwrap().is_empty());
    }

    #[test]
    fn a_file_swapped_after_the_scan_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let (path, data) = sample(dir.path());
        let scanned: [u8; 32] = Sha256::digest(b"what was scanned").into();
        let e = v.quarantine_exact(&path, &scanned, "test").unwrap_err();
        assert!(matches!(e, VaultError::HashMismatch(_)), "{e}");
        assert!(path.exists() && v.list().unwrap().is_empty());
        let right: [u8; 32] = Sha256::digest(&data).into();
        v.quarantine_exact(&path, &right, "test").unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn blob_is_inert_and_not_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let (path, _) = sample(dir.path());
        let item = v.quarantine(&path, "test").unwrap();
        let blob_path = v.blob_path(&item.id);
        assert_eq!(blob_path.extension().unwrap(), BLOB_EXTENSION);
        let blob = std::fs::read(&blob_path).unwrap();
        assert!(blob.starts_with(MAGIC));
        assert!(!blob.starts_with(b"MZ"));
        let marker = b"THIS-IS-THE-ORIGINAL-PAYLOAD-";
        assert!(!blob.windows(marker.len()).any(|w| w == marker));
        // Only one item file pair, no leftover temporaries.
        let names: Vec<String> = std::fs::read_dir(v.dir().join(ITEMS_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
    }

    #[test]
    fn tampered_blob_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let (path, _) = sample(dir.path());
        let item = v.quarantine(&path, "test").unwrap();
        let blob_path = v.blob_path(&item.id);
        let mut blob = std::fs::read(&blob_path).unwrap();
        let i = blob.len() / 2;
        blob[i] ^= 1;
        std::fs::write(&blob_path, blob).unwrap();
        assert!(matches!(
            v.restore(&item.id, None, false),
            Err(VaultError::Decrypt(_))
        ));
        assert!(!path.exists(), "nothing may be written on failure");
        assert_eq!(v.list().unwrap().len(), 1);
    }

    #[test]
    fn blob_swapped_under_another_id_fails() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let (a, _) = sample(dir.path());
        let ia = v.quarantine(&a, "a").unwrap();
        let (b, _) = sample(dir.path());
        let ib = v.quarantine(&b, "b").unwrap();
        std::fs::copy(v.blob_path(&ia.id), v.blob_path(&ib.id)).unwrap();
        assert!(matches!(v.decrypt(&ib.id), Err(VaultError::Decrypt(_))));
    }

    #[test]
    fn wrong_key_fails() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = sample(dir.path());
        let item = vault(dir.path()).quarantine(&path, "test").unwrap();
        let other = Vault::with_key(dir.path().join("vault"), [8u8; 32]);
        assert!(matches!(
            other.restore(&item.id, None, false),
            Err(VaultError::Decrypt(_))
        ));
        assert!(!path.exists());
    }

    #[test]
    fn restore_refuses_to_overwrite_without_force() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let (path, data) = sample(dir.path());
        let item = v.quarantine(&path, "test").unwrap();
        std::fs::write(&path, b"new file").unwrap();
        assert!(matches!(
            v.restore(&item.id, None, false),
            Err(VaultError::Exists(_))
        ));
        assert_eq!(std::fs::read(&path).unwrap(), b"new file");
        // To a chosen path instead, creating folders as needed.
        let elsewhere = dir.path().join("restored").join("copy.bin");
        assert_eq!(
            v.restore(&item.id, Some(&elsewhere), false).unwrap(),
            elsewhere
        );
        assert_eq!(std::fs::read(&elsewhere).unwrap(), data);
    }

    #[test]
    fn restore_with_force_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let (path, data) = sample(dir.path());
        let item = v.quarantine(&path, "test").unwrap();
        std::fs::write(&path, b"new file").unwrap();
        v.restore(&item.id, None, true).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), data);
    }

    #[test]
    fn list_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let mut ids = vec![];
        for n in 0..3 {
            let p = dir.path().join(format!("f{n}.exe"));
            std::fs::write(&p, format!("payload {n}")).unwrap();
            ids.push(v.quarantine(&p, &format!("reason {n}")).unwrap().id);
        }
        // Same-millisecond items are ordered by id, so compare as sets.
        let mut listed: Vec<String> = v.list().unwrap().into_iter().map(|i| i.id).collect();
        listed.sort();
        let mut expected = ids.clone();
        expected.sort();
        assert_eq!(listed, expected);
        assert_eq!(v.get(&ids[1]).unwrap().reason, "reason 1");
        v.delete(&ids[1]).unwrap();
        assert_eq!(v.list().unwrap().len(), 2);
        assert!(!v.blob_path(&ids[1]).exists());
        assert!(matches!(v.delete(&ids[1]), Err(VaultError::NotFound(_))));
    }

    #[test]
    fn ids_cannot_escape_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        for bad in [r"..\..\x", "a/b", "", "zz"] {
            assert!(matches!(v.get(bad), Err(VaultError::NotFound(_))), "{bad}");
            assert!(matches!(v.decrypt(bad), Err(VaultError::NotFound(_))));
        }
    }

    #[test]
    fn readonly_original_is_still_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let (path, _) = sample(dir.path());
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms).unwrap();
        let item = v.quarantine(&path, "test").unwrap();
        assert_eq!(item.original, OriginalStatus::Deleted);
    }

    #[test]
    fn works_as_the_response_engine_quarantine() {
        use poisav_response::Quarantine;
        let dir = tempfile::tempdir().unwrap();
        let v = vault(dir.path());
        let (path, _) = sample(dir.path());
        let msg = Quarantine::quarantine(&v, &path, "killed").unwrap();
        assert!(msg.contains("original deleted"), "{msg}");
        assert_eq!(v.list().unwrap()[0].reason, "killed");
    }
}

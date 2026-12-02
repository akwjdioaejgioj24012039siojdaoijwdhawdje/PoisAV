//! Protecting the vault key at rest.

use crate::VaultError;

/// Wraps and unwraps the vault's AES key for storage on disk.
pub trait KeyProtector {
    /// Turns the raw key into a blob safe to write to disk.
    fn protect(&self, key: &[u8]) -> Result<Vec<u8>, VaultError>;
    /// Recovers the raw key from a blob made by [`KeyProtector::protect`].
    fn unprotect(&self, blob: &[u8]) -> Result<Vec<u8>, VaultError>;
}

/// Whose DPAPI secret protects the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// Any process on this machine can unwrap it, but no other machine can. For
    /// the PoisAV service; the vault folder's permissions keep users out.
    Machine,
    /// Only this Windows user, on this machine. For tests and per-user use.
    User,
}

/// Windows Data Protection API (`CryptProtectData`).
#[derive(Debug, Clone, Copy)]
pub struct Dpapi {
    /// Machine or user scope.
    pub scope: Scope,
}

#[cfg(windows)]
impl KeyProtector for Dpapi {
    fn protect(&self, key: &[u8]) -> Result<Vec<u8>, VaultError> {
        crate::win::dpapi_protect(key, self.scope)
    }
    fn unprotect(&self, blob: &[u8]) -> Result<Vec<u8>, VaultError> {
        crate::win::dpapi_unprotect(blob, self.scope)
    }
}

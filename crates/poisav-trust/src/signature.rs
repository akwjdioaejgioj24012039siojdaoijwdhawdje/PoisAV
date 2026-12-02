//! Code-signature results, and the trait that looks them up.

use std::fmt;
use std::path::Path;

/// Where a valid signature came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureSource {
    /// An Authenticode signature embedded in the file itself.
    Embedded,
    /// The file's hash is listed in a signed Windows catalog (`.cat`) file.
    Catalog,
}

/// The result of checking a file's signature.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SignatureStatus {
    /// Signed, and the signature checks out.
    Signed {
        /// Subject name of the signing (leaf) certificate, e.g. "Microsoft Windows".
        signer: String,
        /// Embedded or catalog.
        source: SignatureSource,
        /// True when Windows could not check revocation (for example offline with
        /// nothing cached). A certificate known to be revoked is never `Signed`.
        revocation_unchecked: bool,
    },
    /// No signature at all, embedded or in a catalog.
    Unsigned,
    /// There is a signature but it doesn't hold: tampered file, revoked or untrusted
    /// certificate, or expired without a timestamp.
    Invalid {
        /// What Windows reported, in words.
        reason: String,
    },
}

impl SignatureStatus {
    /// The signer's name if validly signed.
    pub fn signer(&self) -> Option<&str> {
        match self {
            SignatureStatus::Signed { signer, .. } => Some(signer),
            _ => None,
        }
    }
}

impl fmt::Display for SignatureStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignatureStatus::Signed {
                signer,
                source,
                revocation_unchecked,
            } => {
                let how = match source {
                    SignatureSource::Embedded => "embedded signature",
                    SignatureSource::Catalog => "catalog signature",
                };
                write!(f, "signed by \"{signer}\" ({how})")?;
                if *revocation_unchecked {
                    write!(f, ", revocation not checked")?;
                }
                Ok(())
            }
            SignatureStatus::Unsigned => f.write_str("unsigned"),
            SignatureStatus::Invalid { reason } => write!(f, "invalid signature: {reason}"),
        }
    }
}

/// Looks up a file's signature. The real one asks Windows; tests use fakes.
pub trait SignatureVerifier {
    /// Checks the file at `path`.
    fn verify(&self, path: &Path) -> SignatureStatus;
}

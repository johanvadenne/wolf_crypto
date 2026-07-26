//! Error type for `wolf-crypto`.

use core::fmt;

/// Errors produced by the crypto primitives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    /// The address string was not valid Bech32m, or decoded to the wrong length.
    InvalidAddress,
    /// The address had a human-readable prefix other than `wlf`.
    WrongHrp,
    /// An ML-KEM operation failed (malformed key or ciphertext bytes).
    KemFailed,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::InvalidAddress => f.write_str("invalid Wolf address"),
            CryptoError::WrongHrp => {
                f.write_str("address has the wrong human-readable prefix (expected `wlf`)")
            }
            CryptoError::KemFailed => f.write_str("ML-KEM operation failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

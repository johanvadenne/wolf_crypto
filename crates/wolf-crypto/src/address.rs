//! Wolf addresses: `BLAKE3(pubkey)` rendered as Bech32m with the `wlf` prefix (Specs §1).

use core::fmt;
use core::str::FromStr;

use bech32::{Bech32m, Hrp};

use crate::error::CryptoError;

/// Length of an address in bytes (a full BLAKE3 digest).
pub const ADDRESS_LEN: usize = 32;

/// Human-readable prefix for Wolf addresses.
pub const ADDRESS_HRP: &str = "wlf";

/// A 32-byte account address. Displays as `wlf1…` (Bech32m).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Address([u8; ADDRESS_LEN]);

impl Address {
    /// Wrap raw address bytes.
    pub const fn from_bytes(bytes: [u8; ADDRESS_LEN]) -> Self {
        Address(bytes)
    }

    /// Borrow the raw address bytes.
    pub const fn as_bytes(&self) -> &[u8; ADDRESS_LEN] {
        &self.0
    }

    /// Render as a Bech32m string with the `wlf` prefix.
    pub fn to_bech32(&self) -> String {
        let hrp = Hrp::parse(ADDRESS_HRP).expect("static HRP is valid");
        bech32::encode::<Bech32m>(hrp, &self.0).expect("address encoding never fails")
    }

    /// Parse a `wlf1…` Bech32m address.
    pub fn from_bech32(s: &str) -> Result<Self, CryptoError> {
        let (hrp, data) = bech32::decode(s).map_err(|_| CryptoError::InvalidAddress)?;
        let expected = Hrp::parse(ADDRESS_HRP).expect("static HRP is valid");
        if hrp != expected {
            return Err(CryptoError::WrongHrp);
        }
        let bytes: [u8; ADDRESS_LEN] = data
            .as_slice()
            .try_into()
            .map_err(|_| CryptoError::InvalidAddress)?;
        Ok(Address(bytes))
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_bech32())
    }
}

impl fmt::Debug for Address {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Address({})", self.to_bech32())
    }
}

impl FromStr for Address {
    type Err = CryptoError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Address::from_bech32(s)
    }
}

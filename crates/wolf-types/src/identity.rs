//! Multi-device identity and social recovery (Concept §2, Menace G4).
//!
//! An identity is anchored by a *stable* address and controlled by a rotatable key, plus a
//! set of per-device sub-keys and a set of social-recovery guardians. Recovery and device
//! changes are authorized by **embedded signatures** over these canonical, domain-separated
//! byte strings — never by the submitting transaction's sender — so authority is decoupled
//! from `address = H(key)` and survives a key rotation.

use wolf_crypto::{Address, Hash};

const DOMAIN_RECOVERY_INIT: &[u8] = b"wolf/identity/recovery-init/v1";
const DOMAIN_RECOVERY_CANCEL: &[u8] = b"wolf/identity/recovery-cancel/v1";
const DOMAIN_ADD_DEVICE: &[u8] = b"wolf/identity/add-device/v1";

fn op_bytes(domain: &[u8], chain_id: Hash, id: &Address, target: Option<&Address>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(domain.len() + 32 + 32 + 32);
    buf.extend_from_slice(domain);
    buf.extend_from_slice(chain_id.as_bytes());
    buf.extend_from_slice(id.as_bytes());
    if let Some(t) = target {
        buf.extend_from_slice(t.as_bytes());
    }
    buf
}

/// What each guardian signs to authorize rotating identity `id`'s controller to `new_key`.
pub fn recovery_init_bytes(chain_id: Hash, id: &Address, new_key: &Address) -> Vec<u8> {
    op_bytes(DOMAIN_RECOVERY_INIT, chain_id, id, Some(new_key))
}

/// What the current controller signs to veto a pending recovery of `id` (G4 contestation).
pub fn recovery_cancel_bytes(chain_id: Hash, id: &Address) -> Vec<u8> {
    op_bytes(DOMAIN_RECOVERY_CANCEL, chain_id, id, None)
}

/// What the current controller signs to authorize adding `device` to identity `id` (R1).
pub fn add_device_bytes(chain_id: Hash, id: &Address, device: &Address) -> Vec<u8> {
    op_bytes(DOMAIN_ADD_DEVICE, chain_id, id, Some(device))
}

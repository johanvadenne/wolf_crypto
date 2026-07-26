//! `wolf-economics` — the monetary rules of Wolf (Émission WLF).
//!
//! Pure, deterministic functions that any chain can recompute and audit:
//! - the **emission curve**: a fixed amount per epoch, halving every four years,
//!   asymptotically approaching the 100 M WLF cap (Émission §1);
//! - the **emission split** 60/25/15 (validators / bootstrap / treasury, §2);
//! - the **fee split** 70/20/10 (provider / context pot / burn, §4);
//! - the **system accounts** that hold the treasury, bootstrap and context pots.
//!
//! Amounts are in *base units*; [`UNIT`] base units make one WLF.

use wolf_crypto::{Address, Hash};

/// Base units per WLF (like gwei for ether: 1 WLF = 10⁹ base units).
pub const UNIT: u128 = 1_000_000_000;

/// Hard cap on the total supply: 100 M WLF (Émission §1).
pub const CAP: u128 = 100_000_000 * UNIT;

/// Epochs per year (1 epoch ≈ 1 h).
pub const EPOCHS_PER_YEAR: u64 = 24 * 365;

/// Years between halvings (R2: first division at four years).
pub const HALVING_YEARS: u64 = 4;

/// Epochs between halvings.
pub const HALVING_EPOCHS: u64 = HALVING_YEARS * EPOCHS_PER_YEAR;

/// Blocks per epoch (Specs §6: 720 blocks ≈ 1 h at 5 s/block).
pub const BLOCKS_PER_EPOCH: u64 = 720;

/// Emission per epoch during the first four-year period: 50 M WLF (half the cap) spread
/// over the first halving window (Émission §1).
pub const INITIAL_EPOCH_EMISSION: u128 = (50_000_000 * UNIT) / HALVING_EPOCHS as u128;

/// WLF minted during epoch `epoch`: `INITIAL_EPOCH_EMISSION` halved once per window.
pub fn emission_per_epoch(epoch: u64) -> u128 {
    let halvings = epoch / HALVING_EPOCHS;
    if halvings >= 128 {
        return 0; // avoid shifting a u128 by ≥ its width
    }
    INITIAL_EPOCH_EMISSION >> halvings
}

/// WLF minted by the block at `height`. Genesis (height 0) mints nothing; every other
/// block mints an equal `1/BLOCKS_PER_EPOCH` share of its epoch's emission. The floor
/// division means the summed supply approaches, but never exceeds, [`CAP`].
pub fn emission_at_height(height: u64) -> u128 {
    if height == 0 {
        return 0;
    }
    let epoch = height / BLOCKS_PER_EPOCH;
    emission_per_epoch(epoch) / BLOCKS_PER_EPOCH as u128
}

/// The three destinations of each epoch's emission (Émission §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmissionSplit {
    /// 60 % — validators (the pay of security).
    pub validators: u128,
    /// 25 % — the bootstrap fund (missions + usage credits).
    pub bootstrap: u128,
    /// 15 % — the protocol treasury.
    pub treasury: u128,
}

impl EmissionSplit {
    /// Split `amount` 60/25/15; the remainder from rounding falls to the treasury so
    /// the parts always sum exactly to `amount`.
    pub fn of(amount: u128) -> Self {
        let validators = amount * 60 / 100;
        let bootstrap = amount * 25 / 100;
        let treasury = amount - validators - bootstrap;
        EmissionSplit {
            validators,
            bootstrap,
            treasury,
        }
    }
}

/// The three destinations of every fee (Émission §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeSplit {
    /// 70 % — the service provider (here, the block proposer).
    pub provider: u128,
    /// 20 % — the context pot (funds guetteurs and relais at Cran 1).
    pub context: u128,
    /// 10 % — burned (the "part du feu"), destroyed forever.
    pub burn: u128,
}

impl FeeSplit {
    /// Split `fee` 70/20/10; the remainder from rounding is burned, so a self-financed
    /// loop always loses at least the burn (the invariant behind C1).
    pub fn of(fee: u128) -> Self {
        let provider = fee * 70 / 100;
        let context = fee * 20 / 100;
        let burn = fee - provider - context;
        FeeSplit {
            provider,
            context,
            burn,
        }
    }
}

fn system_address(tag: &[u8]) -> Address {
    Address::from_bytes(*Hash::of(tag).as_bytes())
}

/// The protocol treasury account (15 % of emission accrues here).
pub fn treasury_address() -> Address {
    system_address(b"wolf/system/treasury")
}

/// The bootstrap fund account (25 % of emission; missions + credits accrue here).
pub fn bootstrap_address() -> Address {
    system_address(b"wolf/system/bootstrap")
}

/// The context pot account (20 % of fees accrue here).
pub fn context_pot_address() -> Address {
    system_address(b"wolf/system/context-pot")
}

/// Format base units as WLF with two decimals, for display.
pub fn format_wlf(base_units: u128) -> String {
    let whole = base_units / UNIT;
    let cents = (base_units % UNIT) / (UNIT / 100);
    format!("{whole}.{cents:02} WLF")
}

// -------------------- caution auto-constituée & vesting --------------------

/// Minimum caution a validator must bond before rewards start partly unlocking (⚙).
/// The simulation flags 50 000 WLF as too low — raise ×4–10 before mainnet.
pub const CAUTION_MIN: u128 = 50_000 * UNIT;

/// Once the minimum is reached, this percentage of each further reward keeps locking
/// as caution (the degressive rate, Distribution §2).
pub const LOCK_RATE_AFTER_MIN_PCT: u32 = 30;

/// Epochs over which a reward vests linearly (≈ 1 year, Distribution §5).
pub const VESTING_EPOCHS: u64 = EPOCHS_PER_YEAR;

/// Blocks during which a unilateral bourse close can be contested before it settles
/// (⚙; ~24 h, Specs §8). Counted in finalized block height.
pub const CONTEST_WINDOW_BLOCKS: u64 = 24 * BLOCKS_PER_EPOCH;

/// Blocks a social-recovery rotation waits before it can be finalized — the window during
/// which the current key can veto it (⚙; ~3 days, Menace G4).
pub const RECOVERY_WINDOW_BLOCKS: u64 = 3 * 24 * BLOCKS_PER_EPOCH;

/// Split a validator reward into `(to_caution, to_liquid)` under caution
/// auto-constitution (Distribution §2): below `min`, everything locks as caution to
/// fill it; above `min`, only `lock_pct` % keeps locking and the rest becomes liquid
/// (itself still subject to vesting). Mirrors the simulation's model B.
pub fn bond_reward(caution: u128, reward: u128, min: u128, lock_pct: u32) -> (u128, u128) {
    if caution >= min {
        let to_caution = reward * lock_pct as u128 / 100;
        (to_caution, reward - to_caution)
    } else {
        let needed = min - caution;
        if reward <= needed {
            (reward, 0)
        } else {
            let excess = reward - needed;
            let excess_lock = excess * lock_pct as u128 / 100;
            (needed + excess_lock, excess - excess_lock)
        }
    }
}

/// The vested portion, as of `now_epoch`, of a linear grant of `amount` that started at
/// `start_epoch` and vests over `vesting_epochs`.
pub fn vested_amount(amount: u128, start_epoch: u64, now_epoch: u64, vesting_epochs: u64) -> u128 {
    if vesting_epochs == 0 {
        return amount;
    }
    let elapsed = now_epoch.saturating_sub(start_epoch);
    if elapsed >= vesting_epochs {
        amount
    } else {
        amount * elapsed as u128 / vesting_epochs as u128
    }
}

// -------------------- inter-chain trust: bridge exposure (A1/D6) --------------------

/// Numerator of the confidence ratio: a chain may export at most this fraction of its total
/// bonded caution across bridges (Menace A1). At 1/3, seizing an entire bridge yields less
/// than the caution an attacker must stake — and lose — to corrupt the chain.
pub const BRIDGE_TRUST_NUM: u128 = 1;
/// Denominator of the confidence ratio.
pub const BRIDGE_TRUST_DEN: u128 = 3;

/// Blocks over which a chain's trust ramps from zero to full: a young chain is trusted less
/// even when well-bonded, blunting the long-con of D6 (build a reputation, then strike).
pub const BRIDGE_TRUST_RAMP_BLOCKS: u64 = 30 * 24 * BLOCKS_PER_EPOCH; // ~30 days

/// The most WLF a chain with `total_caution` may have outstanding across bridges (A1).
pub fn max_bridge_exposure(total_caution: u128) -> u128 {
    total_caution * BRIDGE_TRUST_NUM / BRIDGE_TRUST_DEN
}

/// Like [`max_bridge_exposure`] but ramped by chain age: linearly from 0 at genesis to the
/// full bound at `ramp_blocks`, then held (D6).
pub fn max_bridge_exposure_at_age(total_caution: u128, age_blocks: u64, ramp_blocks: u64) -> u128 {
    let full = max_bridge_exposure(total_caution);
    if ramp_blocks == 0 || age_blocks >= ramp_blocks {
        full
    } else {
        full * age_blocks as u128 / ramp_blocks as u128
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emission_halves_every_window() {
        let e0 = emission_per_epoch(0);
        assert_eq!(e0, INITIAL_EPOCH_EMISSION);
        assert_eq!(emission_per_epoch(HALVING_EPOCHS), e0 / 2);
        assert_eq!(emission_per_epoch(2 * HALVING_EPOCHS), e0 / 4);
        assert_eq!(emission_per_epoch(HALVING_EPOCHS - 1), e0); // still first window
    }

    #[test]
    fn first_period_emits_about_fifty_million() {
        // Sum epoch emissions across the first four-year window.
        let mut total = 0u128;
        for epoch in 0..HALVING_EPOCHS {
            total += emission_per_epoch(epoch);
        }
        // Within a hair of 50 M WLF (floor division loses at most 1 base unit/epoch).
        let fifty_million = 50_000_000 * UNIT;
        assert!(total <= fifty_million);
        assert!(total > fifty_million - HALVING_EPOCHS as u128);
    }

    #[test]
    fn cumulative_supply_never_exceeds_cap() {
        // Sum 40 years of epochs (ten halving windows).
        let mut total = 0u128;
        for epoch in 0..(40 * EPOCHS_PER_YEAR) {
            total += emission_per_epoch(epoch);
        }
        assert!(total <= CAP, "supply {total} exceeds cap {CAP}");
        assert!(total > 99_000_000 * UNIT, "most of the supply should be emitted by year 40");
    }

    #[test]
    fn per_block_emission_sums_to_epoch() {
        // The 720 blocks of epoch 0 sum to (almost) the epoch's emission.
        let per_block = emission_at_height(1);
        let epoch = emission_per_epoch(0);
        assert_eq!(per_block, epoch / BLOCKS_PER_EPOCH as u128);
        assert!(per_block * BLOCKS_PER_EPOCH as u128 <= epoch);
        assert_eq!(emission_at_height(0), 0); // genesis mints nothing
    }

    #[test]
    fn splits_sum_to_input_and_hit_ratios() {
        let e = EmissionSplit::of(1_000);
        assert_eq!(e.validators + e.bootstrap + e.treasury, 1_000);
        assert_eq!((e.validators, e.bootstrap, e.treasury), (600, 250, 150));

        let f = FeeSplit::of(1_000);
        assert_eq!(f.provider + f.context + f.burn, 1_000);
        assert_eq!((f.provider, f.context, f.burn), (700, 200, 100));

        // Rounding: the remainder is always accounted for (burn / treasury).
        let f = FeeSplit::of(7);
        assert_eq!(f.provider + f.context + f.burn, 7);
    }

    #[test]
    fn system_accounts_are_distinct() {
        assert_ne!(treasury_address(), bootstrap_address());
        assert_ne!(treasury_address(), context_pot_address());
        assert_ne!(bootstrap_address(), context_pot_address());
    }

    #[test]
    fn format_is_readable() {
        assert_eq!(format_wlf(0), "0.00 WLF");
        assert_eq!(format_wlf(UNIT), "1.00 WLF");
        assert_eq!(format_wlf(UNIT + UNIT / 2), "1.50 WLF");
    }

    #[test]
    fn bond_reward_locks_everything_below_min() {
        // Far below the minimum: the whole reward becomes caution.
        assert_eq!(bond_reward(0, 100, 1_000, 30), (100, 0));
        assert_eq!(bond_reward(500, 100, 1_000, 30), (100, 0));
    }

    #[test]
    fn bond_reward_is_degressive_above_min() {
        // At the minimum: 30 % locks, 70 % liquid.
        assert_eq!(bond_reward(1_000, 100, 1_000, 30), (30, 70));
    }

    #[test]
    fn bond_reward_crosses_the_minimum() {
        // caution 950, min 1000: 50 fills the minimum, the remaining 50 splits 30/70.
        assert_eq!(bond_reward(950, 100, 1_000, 30), (50 + 15, 35));
    }

    #[test]
    fn vesting_is_linear() {
        assert_eq!(vested_amount(1_000, 10, 10, 100), 0); // just granted
        assert_eq!(vested_amount(1_000, 10, 60, 100), 500); // halfway
        assert_eq!(vested_amount(1_000, 10, 110, 100), 1_000); // fully vested
        assert_eq!(vested_amount(1_000, 10, 999, 100), 1_000); // past the end
    }

    #[test]
    fn bridge_exposure_is_bounded_by_caution() {
        assert_eq!(max_bridge_exposure(3_000), 1_000); // one third
        assert_eq!(max_bridge_exposure(0), 0);
        // Never exceeds a third of the stake, so a bridge seizure is dwarfed by the caution
        // an attacker forfeits.
        assert!(max_bridge_exposure(9_001) * BRIDGE_TRUST_DEN <= 9_001);
    }

    #[test]
    fn bridge_trust_ramps_with_age() {
        let full = max_bridge_exposure(3_000); // 1000
        assert_eq!(max_bridge_exposure_at_age(3_000, 0, 100), 0);
        assert_eq!(max_bridge_exposure_at_age(3_000, 50, 100), full / 2);
        assert_eq!(max_bridge_exposure_at_age(3_000, 100, 100), full);
        assert_eq!(max_bridge_exposure_at_age(3_000, 500, 100), full); // capped
    }
}

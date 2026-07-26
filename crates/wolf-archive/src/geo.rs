//! Speed-of-light geography: the archive-desserte measures diversity in *milliseconds*,
//! not identities, so it escapes the diversity-oracle problem (C7).
//!
//! You cannot be in two places at once, and a signal cannot outrun light. So a machine
//! that claims to serve from many locations betrays itself: auditors scattered around
//! the globe measure round-trip times that are geometrically inconsistent with the
//! claim. Two "serving points" that are really one machine share the same latency
//! fingerprint; a machine claiming a far location while sitting next to an auditor
//! answers faster than light from that location allows.
//!
//! Note on determinism: this module uses `f64` and is an **off-chain auditing** tool
//! (mystery shoppers, reward hints). Any on-chain use of these numbers must move to
//! conservative fixed-point/interval arithmetic — a diversity metric must only ever
//! *under*-estimate the score (Émission, C7), never over-estimate.

/// Mean Earth radius (km).
pub const EARTH_RADIUS_KM: f64 = 6371.0;

/// Signal speed in optical fiber ≈ 2/3 c ≈ 200 km per millisecond.
pub const FIBER_KM_PER_MS: f64 = 200.0;

/// A point on the Earth's surface.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct GeoPoint {
    pub lat: f64,
    pub lon: f64,
}

impl GeoPoint {
    pub fn new(lat: f64, lon: f64) -> Self {
        GeoPoint { lat, lon }
    }

    /// Great-circle distance to `other` in kilometres (haversine).
    pub fn distance_km(&self, other: &GeoPoint) -> f64 {
        let (lat1, lat2) = (self.lat.to_radians(), other.lat.to_radians());
        let dlat = (other.lat - self.lat).to_radians();
        let dlon = (other.lon - self.lon).to_radians();
        let a =
            (dlat / 2.0).sin().powi(2) + lat1.cos() * lat2.cos() * (dlon / 2.0).sin().powi(2);
        2.0 * EARTH_RADIUS_KM * a.sqrt().clamp(-1.0, 1.0).asin()
    }
}

/// The fastest a round trip over `km` can possibly be, in milliseconds — the light
/// floor. A measured RTT below this (for a claimed distance) is physically impossible.
pub fn light_floor_rtt_ms(km: f64) -> f64 {
    2.0 * km / FIBER_KM_PER_MS
}

/// Model a probe: the RTT an auditor measures to a server, as the light floor plus a
/// fixed processing/queuing overhead. (Real deployments measure this on the wire; here
/// it drives the demo and tests deterministically.)
pub fn probe_rtt_ms(server: &GeoPoint, auditor: &GeoPoint, overhead_ms: f64) -> f64 {
    light_floor_rtt_ms(server.distance_km(auditor)) + overhead_ms
}

/// The latency fingerprint of a server: its RTTs to an ordered set of auditors.
pub fn fingerprint(server: &GeoPoint, auditors: &[GeoPoint], overhead_ms: f64) -> Vec<f64> {
    auditors
        .iter()
        .map(|a| probe_rtt_ms(server, a, overhead_ms))
        .collect()
}

/// Whether two fingerprints come from the same physical origin (every RTT within
/// `tol_ms`). Two serving contracts with the same fingerprint are one machine.
pub fn same_origin(a: &[f64], b: &[f64], tol_ms: f64) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| (x - y).abs() <= tol_ms)
}

/// Count the distinct physical origins among fingerprints (greedy clustering). This is
/// the geographic diversity the archive actually rewards — faking N locations from one
/// machine still counts as one.
pub fn count_distinct_origins(fingerprints: &[Vec<f64>], tol_ms: f64) -> usize {
    let mut representatives: Vec<&Vec<f64>> = Vec::new();
    for fp in fingerprints {
        if !representatives.iter().any(|r| same_origin(r, fp, tol_ms)) {
            representatives.push(fp);
        }
    }
    representatives.len()
}

/// Whether a *claimed* location is consistent with what auditors measured: no auditor
/// may have seen an RTT below the light floor for the claimed distance. A machine
/// claiming to be in Tokyo while sitting in Paris fails at the New York auditor.
pub fn claim_is_plausible(
    claimed: &GeoPoint,
    auditors: &[GeoPoint],
    measured_rtt_ms: &[f64],
    tol_ms: f64,
) -> bool {
    auditors.len() == measured_rtt_ms.len()
        && auditors
            .iter()
            .zip(measured_rtt_ms)
            .all(|(a, &m)| m + tol_ms >= light_floor_rtt_ms(claimed.distance_km(a)))
}

/// Estimate a server's true location from auditor RTTs (multilateration by grid
/// search): the point whose predicted fingerprint best matches the measurements. Used
/// to *show* where a fraudster really is; the diversity decision rests on clustering.
pub fn triangulate(auditors: &[GeoPoint], measured_rtt_ms: &[f64], overhead_ms: f64) -> GeoPoint {
    fn residual(p: &GeoPoint, auditors: &[GeoPoint], measured: &[f64], overhead: f64) -> f64 {
        auditors
            .iter()
            .zip(measured)
            .map(|(a, &m)| (probe_rtt_ms(p, a, overhead) - m).powi(2))
            .sum()
    }
    fn best_in(
        bounds: (f64, f64, f64, f64),
        step: f64,
        auditors: &[GeoPoint],
        measured: &[f64],
        overhead: f64,
    ) -> GeoPoint {
        let (lat0, lat1, lon0, lon1) = bounds;
        let mut best = GeoPoint::new(0.0, 0.0);
        let mut best_err = f64::INFINITY;
        let mut lat = lat0;
        while lat <= lat1 {
            let mut lon = lon0;
            while lon <= lon1 {
                let p = GeoPoint::new(lat, lon);
                let err = residual(&p, auditors, measured, overhead);
                if err < best_err {
                    best_err = err;
                    best = p;
                }
                lon += step;
            }
            lat += step;
        }
        best
    }
    // Coarse sweep of the whole globe, then refine around the best cell.
    let coarse = best_in((-90.0, 90.0, -180.0, 180.0), 3.0, auditors, measured_rtt_ms, overhead_ms);
    best_in(
        (coarse.lat - 3.0, coarse.lat + 3.0, coarse.lon - 3.0, coarse.lon + 3.0),
        0.25,
        auditors,
        measured_rtt_ms,
        overhead_ms,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // A few real-ish cities.
    fn paris() -> GeoPoint {
        GeoPoint::new(48.85, 2.35)
    }
    fn new_york() -> GeoPoint {
        GeoPoint::new(40.71, -74.01)
    }
    fn tokyo() -> GeoPoint {
        GeoPoint::new(35.68, 139.69)
    }
    fn sydney() -> GeoPoint {
        GeoPoint::new(-33.87, 151.21)
    }

    fn auditors() -> Vec<GeoPoint> {
        vec![paris(), new_york(), tokyo(), sydney()]
    }

    #[test]
    fn distances_are_sane() {
        // Paris–New York is ~5 800 km; light floor RTT ~58 ms.
        let d = paris().distance_km(&new_york());
        assert!((5500.0..6100.0).contains(&d), "paris-ny = {d}");
        let rtt = light_floor_rtt_ms(d);
        assert!((55.0..62.0).contains(&rtt), "rtt = {rtt}");
        assert!(paris().distance_km(&paris()) < 1.0);
    }

    #[test]
    fn distinct_locations_are_counted_but_a_single_machine_is_not() {
        let aud = auditors();
        // Three honest archivers in three cities.
        let honest = [
            fingerprint(&paris(), &aud, 5.0),
            fingerprint(&new_york(), &aud, 5.0),
            fingerprint(&tokyo(), &aud, 5.0),
        ];
        assert_eq!(count_distinct_origins(&honest, 2.0), 3);

        // A fraudster runs three contracts, all served from one Paris machine.
        let sybil = [
            fingerprint(&paris(), &aud, 5.0),
            fingerprint(&paris(), &aud, 5.0),
            fingerprint(&paris(), &aud, 5.0),
        ];
        assert_eq!(count_distinct_origins(&sybil, 2.0), 1);
    }

    #[test]
    fn a_teleport_claim_is_rejected_by_the_light_floor() {
        let aud = auditors();
        // Actually in Paris, but claims to be in Tokyo.
        let measured = fingerprint(&paris(), &aud, 5.0);
        assert!(!claim_is_plausible(&tokyo(), &aud, &measured, 2.0));
        // An honest Paris server's own claim holds up.
        assert!(claim_is_plausible(&paris(), &aud, &measured, 6.0));
    }

    #[test]
    fn triangulation_recovers_the_true_origin() {
        let aud = auditors();
        let truth = new_york();
        let measured = fingerprint(&truth, &aud, 5.0);
        let est = triangulate(&aud, &measured, 5.0);
        // Within a few hundred km of the truth.
        assert!(est.distance_km(&truth) < 400.0, "est {est:?} vs {truth:?}");
    }
}

//! Public handoff work allowance, selected before opening a finite read.
//! This policy grants no nonce, approval or cryptographic authority.

/// Consecutive observation queries before ordinary recovery gets a turn.
/// This is route-owned and must not be reset by a replacement observation.
pub const OBSERVATION_QUERY_BURST: usize = 8;

/// Choose the original read allowance for the authenticated table geometry.
///
/// Size for two bounded data pages, their inclusive timestamp boundaries,
/// and an empty older page per publisher and route. Include the existing
/// ordinary-recovery share and fifteen seconds for final local receipts.
/// Keep at least sixty seconds and never exceed a full delivery episode.
/// The caller must also cap the absolute deadline at its actual episode end.
///
/// This is a work allowance, not a completeness guarantee. Larger, ambiguous,
/// delayed or omitting histories may still leave the read unconfirmed. The
/// budget cannot be recalculated to extend a read which has already started.
/// Returns `None` outside the supported 1–20 publishers and 1–8 routes.
pub fn handoff_read_seconds(publishers: u8, routes: u8) -> Option<u64> {
    if !(1..=20).contains(&publishers) || !(1..=8).contains(&routes) {
        return None;
    }
    // RecoverySchedule issues at most one finite query per elapsed second.
    let pages_per_route = u64::from(publishers) * 5;
    let ordinary_per_route = pages_per_route.div_ceil(OBSERVATION_QUERY_BURST as u64);
    Some(((pages_per_route + ordinary_per_route) * u64::from(routes) + 15).clamp(60, 900))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handoff_allowance_accounts_for_publishers_routes_and_fair_service() {
        assert_eq!(handoff_read_seconds(2, 3), Some(60));
        assert_eq!(handoff_read_seconds(5, 1), Some(60));
        assert_eq!(handoff_read_seconds(5, 3), Some(102));
        assert_eq!(handoff_read_seconds(20, 1), Some(128));
        assert_eq!(handoff_read_seconds(20, 3), Some(354));
        assert_eq!(handoff_read_seconds(20, 8), Some(900));
        for publishers in 1..=20 {
            for routes in 1..=8 {
                let seconds = handoff_read_seconds(publishers, routes).unwrap();
                assert!((60..=900).contains(&seconds));
                if publishers > 1 {
                    assert!(seconds >= handoff_read_seconds(publishers - 1, routes).unwrap());
                }
                if routes > 1 {
                    assert!(seconds >= handoff_read_seconds(publishers, routes - 1).unwrap());
                }
            }
        }
    }

    #[test]
    fn unknown_handoff_geometry_has_no_allowance() {
        for (publishers, routes) in [(0, 1), (21, 1), (1, 0), (1, 9), (255, 255)] {
            assert_eq!(handoff_read_seconds(publishers, routes), None);
        }
    }
}

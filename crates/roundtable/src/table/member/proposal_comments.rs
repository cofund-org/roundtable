//! Authenticated member notes for presentation beside an immutable payment.
use bitcoin::Txid;

use super::Member;
use crate::store::orderings::LedgerError;
use crate::store::orderings::ProposalComment;
use crate::table::member_name::MemberNameSnapshot;

/// One member's first nonempty note for an exact transaction. A later seal
/// cannot edit it, and the note grants no signing or replacement authority.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MemberProposalComment {
    /// Zero-based formed roster seat of the authenticated inner-seal author.
    pub slot: u8,
    /// Exact signed inner seal that carried this note.
    pub logical_id: [u8; 32],
    /// UTF-8 presentation text, bounded to 256 bytes.
    pub text: String,
}

impl Member {
    /// Return bounded member-authored notes in formed roster seat order.
    /// An author absent from the current roster projection is omitted rather
    /// than attributed to a claimed proposer slot or a relay publisher.
    pub fn proposal_comments(
        &self,
        txid: &Txid,
    ) -> Result<Vec<MemberProposalComment>, LedgerError> {
        let roster = self.member_names();
        let stored = self.ledger.proposal_comments(txid)?;
        Ok(project_comments(&roster, stored))
    }
}

fn project_comments(
    roster: &[MemberNameSnapshot],
    stored: Vec<ProposalComment>,
) -> Vec<MemberProposalComment> {
    let mut comments = Vec::with_capacity(stored.len());
    for note in stored {
        let Some(seat) = roster.iter().find(|seat| {
            seat.seal_public
                .is_some_and(|key| key.serialize() == note.author)
        }) else {
            // A missing optional name/roster projection may hide a note, but
            // presentation data must not make valid payment detail unavailable.
            continue;
        };
        if comments
            .iter()
            .any(|old: &MemberProposalComment| old.slot == seat.slot)
        {
            continue;
        }
        comments.push(MemberProposalComment {
            slot: seat.slot,
            logical_id: note.logical_id,
            text: note.text,
        });
    }
    comments.sort_by_key(|note| note.slot);
    comments
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash as _;
    use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};

    #[test]
    fn missing_name_projection_only_hides_unmappable_note() {
        let secp = Secp256k1::new();
        let known = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[1; 32]).unwrap(),
        ))
        .0;
        let unknown = XOnlyPublicKey::from_keypair(&Keypair::from_secret_key(
            &secp,
            &SecretKey::from_slice(&[2; 32]).unwrap(),
        ))
        .0;
        let roster = vec![MemberNameSnapshot {
            slot: 0,
            seal_public: Some(known),
            publisher_public: None,
            claimed: true,
            name: None,
            name_conflict: false,
        }];
        let txid = Txid::from_byte_array([3; 32]);
        let stored = vec![
            ProposalComment {
                txid,
                author: unknown.serialize(),
                logical_id: [4; 32],
                text: "Unmapped".into(),
            },
            ProposalComment {
                txid,
                author: known.serialize(),
                logical_id: [5; 32],
                text: "Known".into(),
            },
        ];
        let visible = project_comments(&roster, stored);
        assert_eq!(visible.len(), 1);
        assert_eq!(visible[0].slot, 0);
        assert_eq!(visible[0].text, "Known");
    }
}

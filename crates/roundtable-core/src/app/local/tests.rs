use super::*;

#[test]
fn foreground_actions_never_borrow_passive_wallet_permission() {
    let txid = "a".repeat(64);
    let values = [
        Action::ApproveFormation {
            candidate_id: txid.clone(),
        },
        Action::RejectFormation,
        Action::RetryFormation,
        Action::ResumeDelivery,
        Action::Republish { txid: txid.clone() },
        Action::CheckSavedSignatures { txid: txid.clone() },
        Action::Hide { txid: txid.clone() },
        Action::Restore { txid: txid.clone() },
        Action::AcknowledgeClosures {
            high_water: u64::MAX,
        },
        Action::StopPaymentWork { txid: txid.clone() },
        Action::DiscardPreparation {
            txid,
            incarnation: u64::MAX,
        },
    ];
    for action in values {
        assert!(!action.passive(), "{action:?}");
        assert!(!action.proposal_advice(), "{action:?}");
    }
}

#[test]
fn local_reads_keep_their_original_lifetime_and_only_four_offer_proposal_advice() {
    let values = [
        Action::Snapshot,
        Action::RefreshExecution,
        Action::SoftwareCustodyWords,
        Action::PublicDescriptors,
        Action::PublicAgreement,
        Action::InvitationDiagnostics,
        Action::OpenProposal {
            txid: "a".repeat(64),
        },
        Action::QueryProposals {
            query: ProposalQuery::Page {
                cursor: None,
                limit: u32::MAX,
            },
        },
        Action::ProjectScreen {
            selected_txid: Some("b".repeat(64)),
        },
    ];
    assert_eq!(values.iter().filter(|a| a.proposal_advice()).count(), 4);
    for action in values {
        assert!(action.passive(), "{action:?}");
    }
}

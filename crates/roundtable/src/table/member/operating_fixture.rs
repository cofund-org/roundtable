//! Operating-wallet tests start with a verified public agreement. Each seat
//! receives fresh local stores and its own deterministic test custody.
use super::{layout, Member, StoreLayout, NOW};
use crate::table::negotiation::{test_support as fixture, Participant, Wire};
use std::sync::OnceLock;

const SEATS: [(u8, u8); 3] = [(3, 4), (6, 7), (8, 9)];

fn agreement() -> &'static [u8] {
    static AGREEMENT: OnceLock<Vec<u8>> = OnceLock::new();
    AGREEMENT.get_or_init(|| {
        let seats = SEATS
            .iter()
            .map(|&(seal, account)| (fixture::key(seal), fixture::account(account)))
            .collect();
        let mut table = fixture::TestFormation::script_with_identities_at(2, seats, NOW - 300);
        table.form();
        assert!(table.at < NOW);
        table.founder.export_recovery(table.at).unwrap()
    })
}

pub(super) struct OperatingGroup {
    pub founder: Member,
    pub alice: Member,
    pub bob: Member,
    pub alice_layout: StoreLayout,
}

fn open_seat(wallet: &StoreLayout, seat: usize, at: u64, public_archive: Option<&[u8]>) -> Member {
    let root = wallet.database.parent().unwrap();
    let formation = StoreLayout::beside(root, "formation");
    let (seal, account) = SEATS[seat];
    let key = fixture::key(seal);
    let account = fixture::account(account);
    let mut participant = match public_archive {
        Some(bytes) => Participant::restore(
            &formation,
            Wire::decode(bytes).unwrap(),
            seat as u8,
            key,
            account,
            fixture::chain(),
            at,
        ),
        None => Participant::reopen(&formation, key, Some(account), fixture::chain(), at),
    }
    .unwrap();
    fixture::isolate_formation(&mut participant, at);
    let mut member = Member::negotiate(
        wallet,
        participant,
        StoreLayout::beside(root, "registry"),
        crate::Network::Regtest,
        at,
    )
    .unwrap();
    super::recovery::attach(&mut member, Vec::new());
    member
}

pub(in crate::table::member) fn restore_seat(label: &str, seat: usize) -> (Member, StoreLayout) {
    let wallet = layout(label);
    let member = open_seat(&wallet, seat, NOW, Some(agreement()));
    assert!(member.is_formed());
    (member, wallet)
}

impl OperatingGroup {
    pub fn new(label: &str) -> Self {
        let (founder, _) = restore_seat(&format!("{label}-founder"), 0);
        let (alice, alice_layout) = restore_seat(&format!("{label}-alice"), 1);
        let (bob, _) = restore_seat(&format!("{label}-bob"), 2);
        Self {
            founder,
            alice,
            bob,
            alice_layout,
        }
    }
}

pub(super) fn reopen_alice(wallet: &StoreLayout, now: u64) -> Member {
    open_seat(wallet, 1, now, None)
}

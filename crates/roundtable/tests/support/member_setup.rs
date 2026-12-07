//! Direct, deterministic member setup for coordinator unit tests.
use super::*;
impl Member {
    /// An operating table for primitive and fault-injection tests with supplied
    /// keys. Browser acceptance and formation tests obtain their policy from
    /// the verified agreement.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn threshold_fixture(
        layout: &StoreLayout,
        identity: Identity,
        account: AccountKey,
        seals: &[SecretKey],
        root: [u8; 32],
        draft: [u8; 32],
        relays: Vec<String>,
        name: &str,
        now: u64,
    ) -> Self {
        let seal = seals[usize::from(identity.my_slot)];
        let secp = Secp256k1::new();
        let relay_sets = RelaySets::new(relays.clone(), relays).unwrap();
        let stream = StreamKey::derive(Plane::Table, &root, &identity.wallet_id).unwrap();
        let context = new_context(
            &identity,
            seals[0].x_only_public_key(&secp).0,
            stream.commitment(),
            &relay_sets,
            name,
        )
        .unwrap();
        let publisher =
            PublisherKey::derive(&seal, &identity.session_id, &identity.wallet_id).unwrap();
        let mut member = Self::open_operating_store(
            layout,
            identity,
            context,
            name.to_owned(),
            relay_sets,
            (seal, publisher, account),
            stream,
            now,
        )
        .unwrap();
        let approvals: Vec<_> = seals
            .iter()
            .map(|s| (s.x_only_public_key(&secp).0, draft))
            .collect();
        member.formation = Formation::observed(
            approvals.len(),
            approvals.len() - 1,
            Some(draft),
            approvals.len(),
        );
        member.joins = approvals
            .iter()
            .enumerate()
            .map(|(slot, (key, _))| (slot as u8, (*key, Vec::new())))
            .collect();
        member.plane = Plane::Table;
        member.table_root = Some(root);
        member.publishers = seals
            .iter()
            .map(|key| {
                PublisherKey::derive(key, &member.identity.session_id, &member.identity.wallet_id)
                    .unwrap()
                    .public()
            })
            .collect();
        member.courier = Self::courier_for(
            Plane::Table,
            &member.identity,
            Some(root),
            member.publisher.public(),
            member.publishers.clone(),
            &member.relays,
            &member.ledger,
            now,
        )
        .unwrap()
        .1;
        member
    }
}

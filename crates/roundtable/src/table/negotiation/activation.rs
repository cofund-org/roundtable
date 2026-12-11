//! Application-local policy alias prevention after unanimous durable agreement.
use super::codec::t;
use super::codec::{a, b, hash, u};
use super::types::Cbor;
use super::*;
use crate::{
    store::orderings::Ledger,
    table::{member::OsEntropy, seams::StoreLayout},
};

/// One shared application registry. Every wallet installation must use this registry.
pub struct WalletRegistry {
    ledger: Ledger,
}
impl core::fmt::Debug for WalletRegistry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("WalletRegistry(..)")
    }
}
impl WalletRegistry {
    /// Open under the same exclusive lease and durability discipline as wallet stores.
    pub fn open(layout: &StoreLayout) -> Result<Self, Error> {
        Ok(Self {
            ledger: Ledger::open(layout, &mut OsEntropy).map_err(|_| Error::Storage)?,
        })
    }
    pub(crate) fn claim(
        &mut self,
        intent: &IntentCore,
        configuration: &Configuration,
        history: Id,
    ) -> Result<(Id, Id), Error> {
        if configuration.choice.frost() {
            return Err(Error::Dependency);
        }
        self.ledger
            .claim_wallet_policy(
                policy_identity(intent, configuration)?,
                intent.wallet,
                history,
            )
            .map_err(|_| Error::Storage)
    }
    /// Authenticate the exact certificate before claiming its scripts and history.
    pub(super) fn claim_agreement(&mut self, wire: &Wire, history: Id) -> Result<(Id, Id), Error> {
        wire.verify(wire, &[])?;
        if matches!(wire, Wire::FrostAgreement { .. }) {
            return self.claim_frost(wire, history);
        }
        self.claim(
            wire.archive_intent()?,
            wire.archive_configuration()?,
            history,
        )
    }
    fn claim_frost(&mut self, wire: &Wire, history: Id) -> Result<(Id, Id), Error> {
        let Wire::FrostAgreement {
            intent,
            configuration,
            claims,
            artifacts,
        } = wire
        else {
            return Err(Error::Unsupported);
        };
        let mut originals = claims.clone();
        originals.extend_from_slice(artifacts);
        let evidence = frost::Evidence::collect(intent, &originals)?;
        let core = intent.intent()?;
        let recovery = evidence.recovery.ok_or(Error::Dependency)?;
        let claim = crate::store::frost_formation::RegistryClaim {
            script: policy_identity(core, configuration)?,
            policy: hash(
                "FrostFinalPolicy/v1",
                &a([
                    b(frost::profile_id()),
                    core.chain.value(),
                    u(core.threshold),
                    u(core.members),
                    configuration.value(),
                    b(frost::recovery_id(recovery.as_bytes())),
                ]),
            ),
            wallet: core.wallet,
            history,
        };
        self.ledger
            .claim_frost_wallet_policy(claim)
            .map_err(|error| match error {
                crate::store::orderings::LedgerError::ContextMismatch => Error::Conflict,
                _ => Error::Storage,
            })?;
        Ok((core.wallet, history))
    }
}
/// The registry either routes to an existing owner or admits one local wallet.
pub(crate) enum Activation {
    ExistingWallet(Id),
    Wallet {
        configuration: Configuration,
        policy: OperatingPolicy,
    },
}

/// Local alias identity of the actual ranged scripts, independent of setup/authentication
/// keys, seat ordering, claimed fingerprints and account origin display metadata.
pub fn policy_identity(intent: &IntentCore, configuration: &Configuration) -> Result<Id, Error> {
    if configuration.choice.frost() {
        let p = frost::project(intent, configuration)?;
        return Ok(hash(
            "LocalFrostWalletPolicy/v1",
            &a([
                intent.chain.value(),
                t(p.descriptor(roundtable_core::spend_verification::script::Keychain::External)),
                t(p.descriptor(roundtable_core::spend_verification::script::Keychain::Internal)),
            ]),
        ));
    }
    if configuration.choice.p2mr() {
        return p2mr_policy_identity(intent, configuration);
    }
    if !configuration.choice.musig2() {
        return script_policy_identity(intent, configuration);
    }
    configuration.check(intent, intent.id())?;
    project_policy(
        intent,
        configuration.choice,
        &configuration
            .members
            .iter()
            .map(|(_, k)| k.clone())
            .collect::<Vec<_>>(),
    )?;
    let keys = configuration
        .members
        .iter()
        .map(|(_, k)| match k {
            KeyBinding::Hd {
                xpub,
                fingerprint,
                origin,
            } => Ok(roundtable_core::spend_verification::script::Cosigner::new(
                *fingerprint,
                origin.clone(),
                *xpub,
            )),
            _ => Err(Error::Unsupported),
        })
        .collect::<Result<Vec<_>, _>>()?;
    let network =
        crate::Network::from_negotiation_chain(&intent.chain).ok_or(Error::Unsupported)?;
    let policy = roundtable_core::spend_verification::script::musig2::RangedMusig2::new(network.bitcoin(), keys)
        .map_err(|_| Error::Malformed)?;
    let aggregate = policy.aggregate_xpub();
    Ok(hash(
        "LocalMusigWalletPolicy/v2",
        &a([
            intent.chain.value(),
            b(aggregate.public_key.serialize()),
            b(aggregate.chain_code),
            a([u(0u8), u(1u8)]),
            u(0u8),
        ]),
    ))
}

/// A Post-quantum table's alias identity: its chain, threshold, and every seat's rules
/// version, device id, static key and identity key, in seat order. Its addresses also need
/// the table root, but its keys already differ for every setup.
fn p2mr_policy_identity(intent: &IntentCore, configuration: &Configuration) -> Result<Id, Error> {
    configuration.check(intent, intent.id())?;
    project_policy(
        intent,
        configuration.choice,
        &configuration
            .members
            .iter()
            .map(|(_, k)| k.clone())
            .collect::<Vec<_>>(),
    )?;
    let members = configuration
        .members
        .iter()
        .map(|(_, key)| match key {
            KeyBinding::P2mr {
                rules_version,
                device,
                static_key,
                identity_key,
            } => Ok(a([
                u(*rules_version),
                b(device),
                b(static_key),
                b(identity_key),
            ])),
            _ => Err(Error::Unsupported),
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Ok(hash(
        "LocalP2mrWalletPolicy/v1",
        &a([intent.chain.value(), u(intent.threshold), a(members)]),
    ))
}

fn script_policy_identity(
    intent: &IntentCore,
    configuration: &Configuration,
) -> Result<Id, Error> {
    configuration.check(intent, intent.id())?;
    project_policy(
        intent,
        configuration.choice,
        &configuration
            .members
            .iter()
            .map(|(_, k)| k.clone())
            .collect::<Vec<_>>(),
    )?;
    let mut keys = configuration
        .members
        .iter()
        .map(|(_, key)| match key {
            KeyBinding::Frost { .. } | KeyBinding::P2mr { .. } => Err(Error::Unsupported),
            KeyBinding::Hd { xpub, .. } => Ok(a([
                u(1u8),
                b(xpub.public_key.serialize()),
                b(xpub.chain_code),
            ])),
        })
        .collect::<Result<Vec<_>, Error>>()?;
    keys.sort_by_key(super::codec::encode);
    Ok(hash(
        "LocalWalletPolicy",
        &a([intent.chain.value(), u(intent.threshold), u(0u8), a(keys)]),
    ))
}

#[cfg(test)]
mod frost_tests {
    use super::*;
    use crate::table::member::Member;
    use crate::table::negotiation::test_support::layout;

    #[test]
    fn frost_registry_binds_full_policy_and_history_after_member_readback() {
        let (mut ps, _) = frost::tests::ceremony("registry-member", 2, 3);
        let raw = frost::tests::finish_before_readback(&mut ps);
        let different = frost::tests::with_different_publishers(&raw, &ps[0]);
        let original = Wire::decode(&raw).unwrap();
        let intent = original.archive_intent().unwrap();
        let configuration = original.archive_configuration().unwrap();
        assert_ne!(configuration, different.archive_configuration().unwrap());
        assert_eq!(
            policy_identity(intent, configuration).unwrap(),
            policy_identity(intent, different.archive_configuration().unwrap()).unwrap()
        );

        let registry_layout = layout("frost-registry-member-claims");
        let mut registry = WalletRegistry::open(&registry_layout).unwrap();
        registry
            .ledger
            .claim_wallet_policy([210; 32], [211; 32], [212; 32])
            .unwrap();
        assert_eq!(
            registry
                .ledger
                .claim_wallet_policy([210; 32], [211; 32], [213; 32])
                .unwrap(),
            ([211; 32], [212; 32])
        );
        drop(registry);

        let mut member = Member::negotiate(
            &layout("frost-registry-operating"),
            ps.remove(0),
            registry_layout.clone(),
            crate::Network::Regtest,
            140,
        )
        .unwrap();
        assert!(member.frost_policy().is_none());
        member.verify_frost_recovery(&raw, 140).unwrap();
        assert!(member.frost_policy().is_some());
        assert!(member.existing_policy_wallet().is_none());
        drop(member);

        let mut registry = WalletRegistry::open(&registry_layout).unwrap();
        let policy = policy_identity(intent, configuration).unwrap();
        let owner = registry.ledger.frost_wallet_policy(policy).unwrap().unwrap();
        assert_eq!(owner.wallet, intent.wallet);
        let history = owner.history;
        assert_eq!(
            registry.claim_agreement(&original, history).unwrap(),
            (owner.wallet, history)
        );
        assert_eq!(
            registry.claim_agreement(&original, [213; 32]),
            Err(Error::Conflict)
        );
        assert_eq!(
            registry.claim_agreement(&different, history),
            Err(Error::Conflict)
        );
        assert_eq!(
            registry
                .ledger
                .claim_wallet_policy([210; 32], [211; 32], [213; 32])
                .unwrap(),
            ([211; 32], [212; 32])
        );
        drop(registry);

        let mut reopened = WalletRegistry::open(&registry_layout).unwrap();
        assert_eq!(
            reopened.ledger.frost_wallet_policy(policy).unwrap(),
            Some(owner.clone())
        );
        assert_eq!(
            reopened.claim_agreement(&different, history),
            Err(Error::Conflict)
        );
        assert_eq!(
            reopened.claim_agreement(&original, history).unwrap(),
            (owner.wallet, history)
        );
    }
}

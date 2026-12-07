//! Exact identities for asynchronous work, never signing capabilities.
//!
//! The owning host allocates fresh owner/operation IDs. Identical identities
//! must describe identical canonical request bytes. No paths, Debug output,
//! platform DTOs or nondeterministic map encoding participates in the digest.
use crate::Network;
use bitcoin::hashes::{sha256, Hash, HashEngine};

type Id = [u8; 32];

#[cfg(feature = "experimental-tally")]
mod projection;
#[cfg(feature = "experimental-tally")]
pub use projection::ProjectionKey;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdentityError {
    ZeroIdentity,
    Exhausted,
}

/// Exact network, wallet, member and local history; not an address network.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    network: Network,
    wallet: Id,
    member: Id,
    history: Id,
}
impl Scope {
    pub fn new(
        network: Network,
        wallet: Id,
        member: Id,
        history: Id,
    ) -> Result<Self, IdentityError> {
        if [wallet, member, history].contains(&[0; 32]) {
            return Err(IdentityError::ZeroIdentity);
        }
        Ok(Self {
            network,
            wallet,
            member,
            history,
        })
    }
    pub fn network(self) -> Network {
        self.network
    }
    pub fn wallet(self) -> Id {
        self.wallet
    }
    pub fn member(self) -> Id {
        self.member
    }
    pub fn history(self) -> Id {
        self.history
    }
}

/// Nonserializable process/session incarnation from the owning host's secure
/// ID allocator. Constructing a label does not establish live ownership.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OwnerGeneration(Id);
impl OwnerGeneration {
    pub fn from_fresh_id(id: Id) -> Result<Self, IdentityError> {
        if id == [0; 32] {
            return Err(IdentityError::ZeroIdentity);
        }
        Ok(Self(id))
    }
}

/// May refer to an existing durable command, but not a restored continuation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationId(Id);
impl OperationId {
    pub fn from_id(id: Id) -> Result<Self, IdentityError> {
        if id == [0; 32] {
            return Err(IdentityError::ZeroIdentity);
        }
        Ok(Self(id))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Phase(u32);
impl Phase {
    pub const FIRST: Self = Self(0);
    pub fn next(self) -> Result<Self, IdentityError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or(IdentityError::Exhausted)
    }
}

/// These are distinct mutation lanes; neither implies cross-store atomicity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreKind {
    Protocol,
    Wallet,
    Command,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OperationKey {
    scope: Scope,
    owner: OwnerGeneration,
    operation: OperationId,
}
impl OperationKey {
    pub fn new(scope: Scope, owner: OwnerGeneration, operation: OperationId) -> Self {
        Self {
            scope,
            owner,
            operation,
        }
    }
    pub fn scope(self) -> Scope {
        self.scope
    }
    pub fn owner(self) -> OwnerGeneration {
        self.owner
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectKey {
    operation: OperationKey,
    store: StoreKind,
    phase: Phase,
    request: Id,
    expected_revision: u64,
}
impl EffectKey {
    /// `canonical_request` must already satisfy the domain's byte/work bounds.
    /// It includes the actual logical records and immutable object references,
    /// reusing their existing canonical encodings/digests. No JSON normalization
    /// or reinterpretation is performed here.
    pub fn new(
        operation: OperationKey,
        store: StoreKind,
        phase: Phase,
        expected_revision: u64,
        canonical_request: &[u8],
    ) -> Self {
        Self {
            operation,
            store,
            phase,
            expected_revision,
            request: hash_fields(b"Roundtable/Runtime/request", &[&[1], canonical_request]),
        }
    }
    pub fn operation(self) -> OperationKey {
        self.operation
    }
    pub fn store(self) -> StoreKind {
        self.store
    }
    pub fn expected_revision(self) -> u64 {
        self.expected_revision
    }
    pub fn request_digest(self) -> Id {
        self.request
    }

    /// Version one: tagged SHA256 of each listed field prefixed by its u64
    /// big-endian byte length. Scalar integers are unsigned big-endian. The
    /// exact genesis and challenge are included, preserving custom Signets.
    pub fn digest(self) -> Id {
        let chain = self.operation.scope.network.negotiation_chain();
        hash_fields(
            b"Roundtable/Runtime/effect",
            &[
                &[1],
                &[chain.network],
                &chain.genesis,
                &chain.signet_challenge,
                &self.operation.scope.wallet,
                &self.operation.scope.member,
                &self.operation.scope.history,
                &self.operation.owner.0,
                &self.operation.operation.0,
                &[match self.store {
                    StoreKind::Protocol => 0,
                    StoreKind::Wallet => 1,
                    StoreKind::Command => 2,
                }],
                &self.phase.0.to_be_bytes(),
                &self.request,
                &self.expected_revision.to_be_bytes(),
            ],
        )
    }
}

/// Digest of exact authenticated command-record payload bytes. This deliberately
/// does not parse or normalize the existing record format.
pub fn command_record_digest(payload: &[u8]) -> Id {
    hash_fields(b"Roundtable/Runtime/command-record", &[&[1], payload])
}

/// One compare-and-replace/create effect in the command store, which has no
/// numeric durable revision. Absence differs from every present payload. These
/// labels cannot replace the adapter's authenticated read and single-writer lease.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordKey {
    operation: OperationKey,
    phase: Phase,
    name: Id,
    expected: Option<Id>,
    result: Id,
}
impl RecordKey {
    /// The adapter bounds logical identity and payload before constructing work.
    /// `expected` is a digest returned by `command_record_digest`, or absence.
    pub fn new(
        operation: OperationKey,
        phase: Phase,
        logical_record: &[u8],
        expected: Option<Id>,
        payload: &[u8],
    ) -> Self {
        Self {
            operation,
            phase,
            name: hash_fields(b"Roundtable/Runtime/command-name", &[&[1], logical_record]),
            expected,
            result: command_record_digest(payload),
        }
    }
    pub fn operation(self) -> OperationKey {
        self.operation
    }
    pub fn phase(self) -> Phase {
        self.phase
    }
    pub fn expected(self) -> Option<Id> {
        self.expected
    }
    pub fn result(self) -> Id {
        self.result
    }
    pub fn digest(self) -> Id {
        let chain = self.operation.scope.network.negotiation_chain();
        hash_fields(
            b"Roundtable/Runtime/command-effect",
            &[
                &[1],
                &[chain.network],
                &chain.genesis,
                &chain.signet_challenge,
                &self.operation.scope.wallet,
                &self.operation.scope.member,
                &self.operation.scope.history,
                &self.operation.owner.0,
                &self.operation.operation.0,
                &self.phase.0.to_be_bytes(),
                &self.name,
                &[u8::from(self.expected.is_some())],
                &self.expected.unwrap_or([0; 32]),
                &self.result,
            ],
        )
    }
}

/// Exact read request. An unconstrained observation and revision zero are
/// distinct. This type cannot be supplied as a durable mutation's effect key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadKey {
    effect: EffectKey,
    expected_revision: Option<u64>,
}
impl ReadKey {
    pub fn new(
        operation: OperationKey,
        store: StoreKind,
        phase: Phase,
        expected_revision: Option<u64>,
        canonical_request: &[u8],
    ) -> Self {
        let request = hash_fields(
            b"Roundtable/Runtime/read-request",
            &[
                &[1],
                &[u8::from(expected_revision.is_some())],
                canonical_request,
            ],
        );
        Self {
            effect: EffectKey::new(
                operation,
                store,
                phase,
                expected_revision.unwrap_or(0),
                &request,
            ),
            expected_revision,
        }
    }
    pub fn operation(self) -> OperationKey {
        self.effect.operation()
    }
    pub fn expected_revision(self) -> Option<u64> {
        self.expected_revision
    }
    pub fn digest(self) -> Id {
        self.effect.digest()
    }
}

/// An exact command-payload observation, with no numeric store revision. The
/// optional payload digest belongs to its receipt, not to a fabricated counter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordReadKey(ReadKey);
impl RecordReadKey {
    pub fn new(operation: OperationKey, phase: Phase, logical_record: &[u8]) -> Self {
        Self(ReadKey::new(
            operation,
            StoreKind::Command,
            phase,
            None,
            logical_record,
        ))
    }
    pub fn operation(self) -> OperationKey {
        self.0.operation()
    }
    pub fn digest(self) -> Id {
        hash_fields(
            b"Roundtable/Runtime/command-read",
            &[&[1], &self.0.digest()],
        )
    }
}

/// One store-opening request. Opening may initialize schemas; it is neither a
/// read nor a single atomic mutation with a pre-existing graph revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OpenKey(EffectKey);
impl OpenKey {
    pub fn new(
        operation: OperationKey,
        store: StoreKind,
        phase: Phase,
        canonical_request: &[u8],
    ) -> Self {
        let request = hash_fields(
            b"Roundtable/Runtime/open-request",
            &[&[1], canonical_request],
        );
        Self(EffectKey::new(operation, store, phase, 0, &request))
    }
    pub fn operation(self) -> OperationKey {
        self.0.operation()
    }
    pub fn digest(self) -> Id {
        self.0.digest()
    }
}

fn hash_fields(tag: &[u8], fields: &[&[u8]]) -> Id {
    let tag = sha256::Hash::hash(tag);
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    for field in fields {
        engine.input(&(field.len() as u64).to_be_bytes());
        engine.input(field);
    }
    sha256::Hash::from_engine(engine).to_byte_array()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn operation() -> OperationKey {
        OperationKey::new(
            Scope::new(Network::Mutinynet, [1; 32], [2; 32], [3; 32]).unwrap(),
            OwnerGeneration::from_fresh_id([4; 32]).unwrap(),
            OperationId::from_id([5; 32]).unwrap(),
        )
    }
    #[test]
    fn effects_separate_every_owner_scope_phase_payload_and_revision() {
        let original = EffectKey::new(
            operation(),
            StoreKind::Protocol,
            Phase::FIRST,
            7,
            b"records",
        );
        let mut alternatives = Vec::new();
        for scope in [
            Scope::new(Network::Signet, [1; 32], [2; 32], [3; 32]).unwrap(),
            Scope::new(Network::Mutinynet, [9; 32], [2; 32], [3; 32]).unwrap(),
            Scope::new(Network::Mutinynet, [1; 32], [9; 32], [3; 32]).unwrap(),
            Scope::new(Network::Mutinynet, [1; 32], [2; 32], [9; 32]).unwrap(),
        ] {
            let mut changed = original;
            changed.operation.scope = scope;
            alternatives.push(changed);
        }
        let mut owner = original;
        owner.operation.owner = OwnerGeneration::from_fresh_id([9; 32]).unwrap();
        alternatives.push(owner);
        let mut id = original;
        id.operation.operation = OperationId::from_id([9; 32]).unwrap();
        alternatives.push(id);
        let mut phase = original;
        phase.phase = Phase::FIRST.next().unwrap();
        alternatives.push(phase);
        alternatives.extend([
            EffectKey::new(operation(), StoreKind::Wallet, Phase::FIRST, 7, b"records"),
            EffectKey::new(
                operation(),
                StoreKind::Protocol,
                Phase::FIRST,
                8,
                b"records",
            ),
            EffectKey::new(
                operation(),
                StoreKind::Protocol,
                Phase::FIRST,
                7,
                b"records\0",
            ),
        ]);
        let mut seen = std::collections::BTreeSet::from([original.digest()]);
        for different in alternatives {
            assert_ne!(different, original);
            assert!(seen.insert(different.digest()));
        }
        assert_eq!(
            original.digest(),
            EffectKey::new(
                operation(),
                StoreKind::Protocol,
                Phase::FIRST,
                7,
                b"records"
            )
            .digest()
        );
        assert_ne!(
            hash_fields(b"t", &[b"ab", b"c"]),
            hash_fields(b"t", &[b"a", b"bc"])
        );
        assert_ne!(
            hash_fields(b"t", &[b"abc"]),
            hash_fields(b"other", &[b"abc"])
        );
    }
    #[test]
    fn zero_labels_and_exhausted_phase_refuse_before_dispatch() {
        assert_eq!(
            Scope::new(Network::Mutinynet, [0; 32], [2; 32], [3; 32]),
            Err(IdentityError::ZeroIdentity)
        );
        assert_eq!(
            OwnerGeneration::from_fresh_id([0; 32]),
            Err(IdentityError::ZeroIdentity)
        );
        assert_eq!(
            OperationId::from_id([0; 32]),
            Err(IdentityError::ZeroIdentity)
        );
        assert_eq!(Phase(u32::MAX).next(), Err(IdentityError::Exhausted));
    }
}

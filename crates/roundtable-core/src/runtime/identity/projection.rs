use super::*;
use crate::store::tally_projection::Plan;

/// One ordered public projection effect. No invented numeric SQL revision and
/// no conversion to a journal/command key. The native read guard remains required.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectionKey {
    operation: OperationKey,
    phase: Phase,
    plan: Plan,
}
impl ProjectionKey {
    pub fn new(operation: OperationKey, phase: Phase, plan: Plan) -> Self {
        Self {
            operation,
            phase,
            plan,
        }
    }
    pub fn operation(self) -> OperationKey {
        self.operation
    }
    pub fn phase(self) -> Phase {
        self.phase
    }
    pub fn plan(self) -> Plan {
        self.plan
    }
    pub fn digest(self) -> Id {
        let chain = self.operation.scope.network.negotiation_chain();
        hash_fields(
            b"Roundtable/Runtime/projection-effect",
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
                &self.plan.digest(),
            ],
        )
    }
}

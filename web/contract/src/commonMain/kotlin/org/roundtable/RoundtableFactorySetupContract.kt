/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

sealed interface RoundtableFactorySetupAction {
    data class OpenInvitation(val network: RoundtableInvitationNetwork, val budgetMs: ULong) : RoundtableFactorySetupAction
    data class OpenDecisions(val network: RoundtableInvitationNetwork, val create: Boolean, val budgetMs: ULong) : RoundtableFactorySetupAction
    data class StageAttempt(val retirementId: String) : RoundtableFactorySetupAction
    data object FreshSetup : RoundtableFactorySetupAction
}
sealed interface RoundtableFactorySetupResult {
    /** Original private review is returned separately, never retrieved by this marker. */
    data object InvitationOpened : RoundtableFactorySetupResult
    /** False is not proof of missing history or permission to replace it. */
    data class DecisionsOpened(val present: Boolean) : RoundtableFactorySetupResult
    data class AttemptStaged(val retirementId: String) : RoundtableFactorySetupResult
    /** Existing selected-attempt observation; no global absence or signing authority. */
    data class FreshSetup(val fresh: Boolean) : RoundtableFactorySetupResult
}
internal fun RoundtableFactorySetupAction.validate(resources: String) {
    if (RoundtableBridgeValues.transactionId(resources) == null) EnvelopeJson.identity()
    if (this is RoundtableFactorySetupAction.StageAttempt && RoundtableBridgeValues.transactionId(retirementId) == null)
        EnvelopeJson.identity()
}
internal fun RoundtableFactorySetupResult.validate() {
    if (this is RoundtableFactorySetupResult.AttemptStaged && RoundtableBridgeValues.transactionId(retirementId) == null)
        EnvelopeJson.identity()
}
fun RoundtableFactorySetupAction.matches(result: RoundtableFactorySetupResult): Boolean = when (this) {
    is RoundtableFactorySetupAction.OpenInvitation -> result === RoundtableFactorySetupResult.InvitationOpened
    is RoundtableFactorySetupAction.OpenDecisions -> result is RoundtableFactorySetupResult.DecisionsOpened
    is RoundtableFactorySetupAction.StageAttempt -> result is RoundtableFactorySetupResult.AttemptStaged && result.retirementId == retirementId
    RoundtableFactorySetupAction.FreshSetup -> result is RoundtableFactorySetupResult.FreshSetup
}

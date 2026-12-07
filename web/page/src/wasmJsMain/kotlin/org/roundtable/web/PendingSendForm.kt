package org.roundtable.web

import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import kotlinx.serialization.json.Json
import org.roundtable.RoundtableHostToPage
import org.roundtable.RoundtableAction
import org.roundtable.RoundtableSendDraft
import org.roundtable.RoundtableSnapshot
import org.roundtable.RoundtableWalletPage
import org.roundtable.activeSendDraft

// Keep only editable form fields in the submitting tab. A cold wallet checks its
// protected command receipts independently before it can accept another payment.
private fun readForm(key: String): String? = js("(() => { try { return sessionStorage.getItem(key) } catch (_) { return null } })()")
private fun storeForm(key: String, value: String): Unit = js("(() => { try { if (sessionStorage.getItem(key) !== value) sessionStorage.setItem(key, value) } catch (_) {} })()")
private fun forgetForm(key: String): Unit = js("(() => { try { sessionStorage.removeItem(key) } catch (_) {} })()")

private fun formKey(state: PageState, network: String): String? {
    val wallet = state.snapshot as? RoundtableSnapshot.Wallet ?: return null
    val table = state.workspaceUiState.selectedTableId ?: return null
    if (state.walletUiState.walletId != wallet.identity.walletId) return null
    return "roundtable.submitted-form.v1.$network.$table.${wallet.identity.walletId}"
}

private data class SubmittedForm(val operationId: String, val draft: RoundtableSendDraft) {
    fun encode(): String = operationId + "\n" + Json.encodeToString(RoundtableSendDraft.serializer(), draft)

    companion object {
        fun decode(text: String): SubmittedForm? {
            if (text.length > 16384) return null
            val id = text.substringBefore('\n', "")
            if (!id.matches(Regex("[0-9a-f]{64}"))) return null
            val draft = runCatching { Json.decodeFromString(RoundtableSendDraft.serializer(), text.substringAfter('\n')) }.getOrNull()
            return draft?.let { SubmittedForm(id, it) }
        }
    }
}

internal fun rememberPreparation(state: PageState, network: String, message: RoundtableHostToPage) {
    val ui = (message as? RoundtableHostToPage.WalletState)?.value ?: return
    val key = formKey(state, network) ?: return
    if (ui.walletId != state.walletUiState.walletId) return
    val id = ui.preparingOperationId
    if (ui.preparingPayment && id != null && ui.preparedOperationId != id && ui.activeSendDraft.recipient.isNotBlank()) {
        storeForm(key, SubmittedForm(id, ui.activeSendDraft).encode())
    } else if (ui.preparedOperationId != null) {
        val saved = readForm(key) ?: return
        if (SubmittedForm.decode(saved)?.operationId == ui.preparedOperationId)
            forgetForm(key)
    }
}

internal fun forgetEditedForm(state: PageState, network: String, incoming: RoundtableAction) {
    val action = (if (incoming is RoundtableAction.ForTable) {
        if (incoming.tableId != state.workspaceUiState.selectedTableId) return
        incoming.action
    } else incoming) as? RoundtableAction.EditSendDraft ?: return
    if (action.restoreOperationId == null && action.walletId == state.walletUiState.walletId)
        formKey(state, network)?.let(::forgetForm)
}

@Composable
internal fun RestorePendingSendForm(state: PageState, network: String, onAction: (RoundtableAction) -> Unit) {
    val ui = state.walletUiState
    val key = formKey(state, network)
    val attempted = androidx.compose.runtime.remember(key) { mutableSetOf<String>() }
    LaunchedEffect(key, ui.page, ui.recoveredPreparationId, ui.preparingPayment, ui.preparationRecoveryPending) {
        if (key == null || ui.page != RoundtableWalletPage.SEND || ui.preparingPayment || ui.preparationRecoveryPending ||
            ui.recoveredPreparationId != null || ui.activeSendDraft != RoundtableSendDraft()) return@LaunchedEffect
        val text = readForm(key) ?: return@LaunchedEffect
        val form = SubmittedForm.decode(text)
        if (form == null) {
            forgetForm(key)
            return@LaunchedEffect
        }
        val wallet = ui.walletId ?: return@LaunchedEffect
        if (attempted.add(form.operationId))
            onAction(RoundtableAction.EditSendDraft(wallet, form.draft, restoreOperationId = form.operationId))
    }
}

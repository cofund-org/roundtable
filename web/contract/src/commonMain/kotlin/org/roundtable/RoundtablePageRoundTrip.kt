/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

/**
 * The page's side of its round trip to the host, in a browser, where the host runs in a worker
 * and answers a moment after each action.
 *
 * A screen drawn from the host's copy of a field the person is typing into lags a keystroke
 * behind, and a text field drawn from a copy that lags puts its cursor back at the start: on an
 * iPhone, typing "123456" into a table's name gave "234561". Android, the desktop and the Apple
 * host apply an edit before their screens next draw, so they never lag. The page is made to
 * behave as they do. It keeps two copies of what the person types into ([RoundtableTypedState]):
 * the host's, from the host's messages, and [shown], what the fields draw.
 *
 * - Each edit the person types is applied to [shown] at once, as the host will apply it
 *   ([RoundtableTypedState.typed]), so the field draws what was typed in the same frame.
 * - Whatever the host sends while it has yet to apply every action the page sent is held, so an
 *   older copy never overwrites a newer edit.
 * - Once the host says it has applied them all ([RoundtableHostToPage.Applied]), the held
 *   messages are applied in the order they came, and [shown] becomes the host's copy. An edit
 *   the host refused or changed is then shown as the host holds it, even when the host sent
 *   nothing for it: a refused edit changes nothing, so nothing is sent.
 *
 * The host sends each of these values the moment it changes, ahead of its [RoundtableHostToPage.Applied]
 * (BrowserPageBridge), so its copy is complete when the round trip catches up.
 */
class RoundtablePageRoundTrip(initial: RoundtableTypedState = RoundtableTypedState()) {
    private var sent = 0L
    private var applied = 0L
    private val held = ArrayList<RoundtableHostToPage>()
    private var host = initial

    /** What the typed fields show: the host's copy, with the edits it has yet to apply on top. */
    var shown: RoundtableTypedState = initial
        private set

    /** Whether the host has yet to apply some action the page sent. */
    val waiting: Boolean get() = applied < sent

    /** The page is sending the host [action]; a typed edit is shown at once. */
    fun sending(action: RoundtableAction) {
        sent++
        shown.typed(action)?.let { shown = it }
    }

    /**
     * [message] from the host goes to [apply] now, or once the host has caught up. The values in
     * [RoundtableTypedState] also go to [shown], which [apply] need not handle.
     */
    fun received(message: RoundtableHostToPage, apply: (RoundtableHostToPage) -> Unit) {
        if (message !is RoundtableHostToPage.Applied) {
            if (waiting) held += message else take(message, apply)
            return
        }
        val wasWaiting = waiting
        applied = maxOf(applied, message.count)
        if (!wasWaiting || waiting) return
        val due = held.toList()
        held.clear()
        due.forEach { take(it, apply) }
        shown = host
    }

    private fun take(message: RoundtableHostToPage, apply: (RoundtableHostToPage) -> Unit) {
        message.typedValue(host)?.let { host = it }
        if (!waiting) shown = host
        apply(message)
    }
}

/** What the person types into, in the values the host sends the page. */
data class RoundtableTypedState(
    val createForm: RoundtableCreateForm = RoundtableCreateForm(),
    val restoreDraft: RoundtableRestoreDraft? = null,
    val walletUiState: RoundtableWalletUiState = RoundtableWalletUiState(),
    val invitationNames: Map<String, String> = emptyMap(),
    val developerLog: RoundtableDeveloperLogUiState = RoundtableDeveloperLogUiState(),
) {
    /**
     * This state with [action] applied as the host applies a typed edit, or null if [action] is
     * not one. Only what a field shows needs to match: the host's own copy, with its guards and
     * limits, replaces this one once it has applied the action.
     */
    fun typed(action: RoundtableAction): RoundtableTypedState? = when (action) {
        is RoundtableAction.ForTable -> typed(action.action)
        is RoundtableAction.EditCreateDraft -> copy(createForm = createForm.edited(action.draft))
        is RoundtableAction.EditRestoreWords -> restoreDraft?.let { copy(restoreDraft = it.copy(words = action.words, attempted = false)) }
        is RoundtableAction.EditSendDraft -> if (action.restoreOperationId != null) null else copy(walletUiState = walletUiState.editActiveSendDraft(action.draft))
        is RoundtableAction.EditInvitationName -> copy(invitationNames = invitationNames + (action.draftKey to action.name))
        is RoundtableAction.DeveloperLog -> when (val command = action.command) {
            is RoundtableDeveloperLogCommand.Search -> copy(developerLog = developerLog.copy(
                filter = developerLog.filter.copy(search = command.text.take(200).takeIf(String::isNotBlank))))
            is RoundtableDeveloperLogCommand.Filter -> copy(developerLog = developerLog.copy(filter = command.query))
            else -> null
        }
        else -> null
    }
}

/** [state] with the value this message carries, if it carries one of [RoundtableTypedState]'s. */
private fun RoundtableHostToPage.typedValue(state: RoundtableTypedState): RoundtableTypedState? = when (this) {
    is RoundtableHostToPage.CreateForm -> state.copy(createForm = value)
    is RoundtableHostToPage.RestoreDraft -> state.copy(restoreDraft = value)
    is RoundtableHostToPage.WalletState -> state.copy(walletUiState = value)
    is RoundtableHostToPage.InvitationNames -> state.copy(invitationNames = value)
    is RoundtableHostToPage.DeveloperLog -> state.copy(developerLog = value)
    else -> null
}

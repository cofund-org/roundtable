/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.roundtable.*
import org.roundtable.ui.components.*
import org.roundtable.ui.platform.formatDeveloperLogDate
import org.roundtable.ui.platform.platformDialogProperties
import org.roundtable.ui.platform.rememberPlatformResumed
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

val LocalDeveloperLogAvailable = staticCompositionLocalOf { false }

/** One timeline; the quick filters are views over the same retained journal. */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeveloperLogScreen(state: RoundtableDeveloperLogUiState, network: String, onAction: (RoundtableAction) -> Unit,
    setupSnapshot: RoundtableSnapshot? = null, setupTableId: String? = null) {
    val resumed by rememberPlatformResumed()
    val send: (RoundtableDeveloperLogCommand) -> Unit = { onAction(RoundtableAction.DeveloperLog(it)) }
    LaunchedEffect(resumed) { send(RoundtableDeveloperLogCommand.Resumed(resumed)) }
    DisposableEffect(Unit) { onDispose { send(RoundtableDeveloperLogCommand.Resumed(false)) } }
    var advanced by rememberSaveable { mutableStateOf(false) }
    var captureOptions by rememberSaveable { mutableStateOf(false) }
    val setup = setupSnapshot?.formationDiagnosticSnapshot()
    var showSetup by rememberSaveable(setupTableId, setup?.tableName) { mutableStateOf(false) }
    org.roundtable.ui.components.BrowserViewLayer("log-filters", advanced) { advanced = it }
    org.roundtable.ui.components.BrowserViewLayer("log-setup", showSetup, setup != null) { showSetup = it }
    if (showSetup && setup != null) AlertDialog(
        onDismissRequest = { showSetup = false }, containerColor = roundtableColors.bg, properties = platformDialogProperties(),
        title = { Text("Setup details", color = roundtableColors.ink) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()).testTag("developer_log_setup_details")) {
                Text("Selected table · ${setup.tableName.ifBlank { "Unnamed table" }}", style = RoundtableType.rowName14,
                    color = roundtableColors.ink, modifier = Modifier.testTag("developer_log_setup_table"))
                Spacer(Modifier.height(12.dp))
                setupTableId?.let { id ->
                    Text("Local table ID", style = RoundtableType.footnote12, color = roundtableColors.ink(65))
                    SelectionContainer { Text(id, style = RoundtableType.monoValue13, color = roundtableColors.ink(65)) }
                    Spacer(Modifier.height(12.dp))
                }
                FormationSetupDetails(setup.progress, if (setup.progress.frost != null) "frost" else "formation")
            }
        },
        confirmButton = { LogAction("Done", "developer_log_setup_done", { showSetup = false }) },
    )
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    val selected = state.inspectedEntry
    Column(Modifier.fillMaxSize().background(roundtableColors.bg).safeDrawingPadding().testTag("developer_log_screen")) {
        Row(
            Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 12.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            BackLink(
                onClick = {
                    send(if (!wide && selected != null) RoundtableDeveloperLogCommand.Inspect(null) else RoundtableDeveloperLogCommand.Close)
                },
                testTag = "developer_log_close",
            )
            Text(if (!wide && selected != null) "Event details" else "Dev logs", style = RoundtableType.title28,
                color = roundtableColors.ink, modifier = Modifier.weight(1f).semantics { heading() })
            NetLabel(network)
        }
        if (!wide && selected != null) {
            EventDetails(selected, send, Modifier.weight(1f))
            return@Column
        }
        Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp)) {
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(20.dp)) {
                RoundtableDeveloperLogView.entries.forEach { view ->
                    Column(Modifier.rtClickable({ send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(categories = view.categories))) },
                        testTag = "developer_log_view_${view.name.lowercase()}").padding(vertical = 9.dp)) {
                        Text(view.label, style = RoundtableType.textPill13,
                            color = if (state.quickView == view) roundtableColors.accent else roundtableColors.ink(45))
                        if (state.quickView == view) HorizontalDivider(Modifier.width(28.dp).padding(top = 6.dp), color = roundtableColors.accent)
                    }
                }
            }
            RuledInput(state.filter.search.orEmpty(), { send(RoundtableDeveloperLogCommand.Search(it)) },
                placeholder = "Search retained history", style = RuledInputStyle.LABEL44, testTag = "developer_log_search")
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(18.dp),
                itemVerticalAlignment = Alignment.CenterVertically) {
                LogMenu(state.filter.tableContext?.let { "Table ${it.take(8)}…" } ?: "All tables", "developer_log_table",
                    listOf("All tables" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(tableContext = null))) }) +
                        state.tables.map { table -> "Table ${table.take(12)}…" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(tableContext = table))) } })
                LogMenu(state.filter.minimumLevel?.label?.let { "$it+" } ?: "All levels", "developer_log_level",
                    listOf("All recorded levels" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(minimumLevel = null))) }) +
                        RoundtableDeveloperLogLevel.entries.map { level ->
                            "${level.label}+" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(minimumLevel = level))) }
                        })
                LogAction(if (advanced) "Fewer filters" else "More filters", "developer_log_filters", { advanced = !advanced })
                if (setup != null) LogAction("Setup details", "developer_log_setup", { showSetup = true })
                LogAction(if (state.paused) "Follow live" else "Pause view", "developer_log_pause", { send(RoundtableDeveloperLogCommand.Pause(!state.paused)) })
                LogAction("Refresh", "developer_log_refresh", { send(RoundtableDeveloperLogCommand.Refresh) }, !state.loading)
            }
            if (advanced) AlertDialog(onDismissRequest = { advanced = false }, containerColor = roundtableColors.bg,
                properties = platformDialogProperties(),
                title = { Text("Filter retained history", color = roundtableColors.ink) },
                text = { Column(Modifier.verticalScroll(rememberScrollState()).dismissOnEscape { advanced = false }) { AdvancedFilters(state, send) } },
                confirmButton = { LogAction("Done", "developer_log_filters_done", { advanced = false }) })
            FlowRow(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(18.dp), itemVerticalAlignment = Alignment.CenterVertically) {
                Text("${state.totalMatching} matched · ${state.entries.size} loaded · UTC", style = RoundtableType.bodySub13, color = roundtableColors.ink(45))
                LogAction("Copy visible", "developer_log_copy", { send(RoundtableDeveloperLogCommand.CopyVisible) }, state.entries.isNotEmpty())
                LogMenu(if (state.exportPending) "Exporting…" else "Export matches", "developer_log_export", listOf(
                    "JSONL with metadata" to { send(RoundtableDeveloperLogCommand.Export(RoundtableDeveloperLogFormat.JSONL)) },
                    "Readable .log with metadata" to { send(RoundtableDeveloperLogCommand.Export(RoundtableDeveloperLogFormat.TEXT)) },
                    "Diagnostic bundle .zip" to { send(RoundtableDeveloperLogCommand.Export(RoundtableDeveloperLogFormat.BUNDLE)) },
                ), !state.exportPending)
                LogAction(if (state.capture.level == RoundtableDeveloperLogLevel.INFO) "Capture: INFO+" else "Capture: ${state.capture.level.label}",
                    "developer_log_capture", { captureOptions = !captureOptions })
            }
            if (captureOptions) CaptureControls(state, send)
            state.capture.expiresUnixMs?.let { expiry ->
                Text("${state.capture.level.label} until ${formatDeveloperLogDate(expiry)} · ${state.capture.tableContext?.let { "table ${it.take(12)}…" } ?: "all tables"} · ${state.capture.categories.joinToString { it.code }.ifEmpty { "all categories" }}",
                    style = RoundtableType.bodySub13, color = roundtableColors.ink(45))
            }
            if (!state.persistenceHealthy || state.writeFailures > 0u || state.queueDrops > 0u || state.invalidRecords > 0u) {
                Text("Diagnostic health: ${if (state.persistenceHealthy) "saving" else "degraded"} · ${state.queueDrops} queue drops · ${state.writeFailures} write failures · ${state.invalidRecords} invalid records",
                    style = RoundtableType.bodySub13, color = if (state.persistenceHealthy) roundtableColors.ink(45) else roundtableColors.dead,
                    modifier = Modifier.testTag("developer_log_persistence"))
            }
            if (state.suppressedRecords > 0u) Text("${state.suppressedRecords} repeated records summarized", style = RoundtableType.bodySub13, color = roundtableColors.ink(45))
            state.error?.let { Text(it, style = RoundtableType.bodySub13, color = roundtableColors.dead, modifier = Modifier.testTag("developer_log_error")) }
            state.notice?.let { Text(it, style = RoundtableType.bodySub13, color = roundtableColors.ink(45)) }
            Spacer(Modifier.height(8.dp))
        }
        HorizontalDivider(color = roundtableColors.ink(10))
        Row(Modifier.weight(1f).fillMaxWidth()) {
            LazyColumn(Modifier.weight(1f).fillMaxHeight().testTag("developer_log_rows"), contentPadding = PaddingValues(horizontal = 24.dp)) {
                if (state.entries.isEmpty()) item("empty") {
                    Text(if (state.loading) "Searching retained history…" else if (state.filter != RoundtableDeveloperLogQuery()) "No retained events match these filters." else "No events recorded yet.",
                        style = RoundtableType.bodySub13, color = roundtableColors.ink(45), modifier = Modifier.padding(vertical = 24.dp).testTag("developer_log_empty"))
                }
                items(state.entries, key = { it.key }) { entry ->
                    CompactEvent(entry, wide && selected == null, entry.key == state.inspectedKey) { send(RoundtableDeveloperLogCommand.Inspect(entry.key)) }
                }
                item("older") {
                    Column(Modifier.fillMaxWidth().padding(vertical = 16.dp)) {
                        if (state.nextBefore != null) LogAction(if (state.loading) "Reading…" else "Load older matches", "developer_log_older", { send(RoundtableDeveloperLogCommand.Older) }, !state.loading)
                        else if (state.initialized && state.entries.isNotEmpty()) Text("Start of retained matches", style = RoundtableType.bodySub13, color = roundtableColors.ink(32))
                        val oldest = state.oldestTimestampUnixMs
                        val latest = state.latestTimestampUnixMs
                        if (oldest != null && latest != null) {
                            Text("Available: ${formatDeveloperLogDate(oldest)} → ${formatDeveloperLogDate(latest)}",
                                style = RoundtableType.bodySub13, color = roundtableColors.ink(32))
                        }
                        Text("Retained history rotates at its size limit.", style = RoundtableType.bodySub13, color = roundtableColors.ink(32))
                    }
                }
            }
            if (wide && selected != null) {
                VerticalDivider(color = roundtableColors.ink(10))
                EventDetails(selected, send, Modifier.width(420.dp).fillMaxHeight())
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AdvancedFilters(state: RoundtableDeveloperLogUiState, send: (RoundtableDeveloperLogCommand) -> Unit) {
    var since by remember(state.filter.sinceUnixMs) { mutableStateOf(state.filter.sinceUnixMs?.let(::formatDeveloperLogDate).orEmpty()) }
    var until by remember(state.filter.untilUnixMs) { mutableStateOf(state.filter.untilUnixMs?.let(::formatDeveloperLogDate).orEmpty()) }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(18.dp)) {
        LogMenu(if (state.filter.categories.size == 1) state.filter.categories.single().code else "Category", "developer_log_category",
            listOf("All categories" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(categories = emptyList()))) }) +
                RoundtableDeveloperLogCategory.entries.map { category -> category.code to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(categories = listOf(category)))) } })
        LogMenu(state.filter.endpoint ?: "All endpoints", "developer_log_endpoint",
            listOf("All endpoints" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(endpoint = null))) }) +
                state.endpoints.map { endpoint -> endpoint to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(endpoint = endpoint))) } })
        LogMenu(state.filter.scheme ?: "All schemes", "developer_log_scheme",
            listOf("All schemes" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(scheme = null))) }) +
                listOf("script", "musig2", "frost").map { scheme -> scheme to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(scheme = scheme))) } })
        LogAction("Clear filters", "developer_log_clear", { send(RoundtableDeveloperLogCommand.Filter(RoundtableDeveloperLogQuery())) })
    }
    RuledInput(state.filter.operationId.orEmpty(), { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(operationId = it.trim().takeIf(String::isNotEmpty)))) },
        placeholder = "Operation ID", style = RuledInputStyle.LABEL44, testTag = "developer_log_operation")
    RuledInput(state.filter.txid.orEmpty(), { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(txid = it.trim().takeIf(String::isNotEmpty)))) },
        placeholder = "Transaction ID", style = RuledInputStyle.LABEL44, testTag = "developer_log_txid")
    RuledInput(state.filter.runId.orEmpty(), { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(runId = it.trim().takeIf(String::isNotEmpty)))) },
        placeholder = "App run ID", style = RuledInputStyle.LABEL44, testTag = "developer_log_run")
    RuledInput(since, { since = it }, placeholder = "From UTC · 2026-09-18T20:00:00Z", style = RuledInputStyle.LABEL44, testTag = "developer_log_since")
    RuledInput(until, { until = it }, placeholder = "Until UTC · optional", style = RuledInputStyle.LABEL44, testTag = "developer_log_until")
    LogAction("Apply time range", "developer_log_apply_time", { send(RoundtableDeveloperLogCommand.TimeRange(since, until)) })
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun CaptureControls(state: RoundtableDeveloperLogUiState, send: (RoundtableDeveloperLogCommand) -> Unit) {
    Text("Capture is separate from viewing. DEBUG/TRACE records new diagnostics for 10 minutes; it cannot recover events that were never recorded.",
        style = RoundtableType.bodySub13, color = roundtableColors.ink(45))
    Text("New capture scope: ${state.filter.tableContext?.let { "table ${it.take(12)}…" } ?: "all tables"} · ${state.filter.categories.joinToString { it.code }.ifEmpty { "all categories" }}",
        style = RoundtableType.bodySub13, color = roundtableColors.ink(45))
    FlowRow(horizontalArrangement = Arrangement.spacedBy(18.dp)) {
        LogAction("DEBUG for 10 min", "developer_log_capture_debug", { send(RoundtableDeveloperLogCommand.Capture(RoundtableDeveloperLogLevel.DEBUG)) }, !state.capturePending)
        LogAction("TRACE for 10 min", "developer_log_capture_trace", { send(RoundtableDeveloperLogCommand.Capture(RoundtableDeveloperLogLevel.TRACE)) }, !state.capturePending)
        if (state.capture.level != RoundtableDeveloperLogLevel.INFO) LogAction("Stop extra capture", "developer_log_capture_stop",
            { send(RoundtableDeveloperLogCommand.Capture(RoundtableDeveloperLogLevel.INFO)) }, !state.capturePending)
    }
}

@Composable
private fun CompactEvent(entry: RoundtableDeveloperLogEntry, wide: Boolean, selected: Boolean, click: () -> Unit) {
    val color = when (entry.level) {
        RoundtableDeveloperLogLevel.ERROR, RoundtableDeveloperLogLevel.WARN -> roundtableColors.dead
        RoundtableDeveloperLogLevel.INFO -> roundtableColors.ink(75)
        else -> roundtableColors.ink(45)
    }
    val time = entry.timestamp.ifEmpty { formatDeveloperLogDate(entry.timestampUnixMs) }
    val message = entry.outcome?.let { "${it.uppercase()} · ${entry.summary}" } ?: entry.summary
    Column(Modifier.fillMaxWidth().background(if (selected) roundtableColors.ink(5) else roundtableColors.bg)
        .rtClickable(click, testTag = "developer_log_entry_${entry.sequence}").padding(vertical = 9.dp)) {
        if (wide) Row(horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.Top) {
            Text(time, style = RoundtableType.bodySub13, color = roundtableColors.ink(45), modifier = Modifier.width(195.dp))
            Text(entry.level.label, style = RoundtableType.textPill13, color = color, modifier = Modifier.width(50.dp))
            Text(entry.category.code, style = RoundtableType.bodySub13, color = roundtableColors.ink(45), modifier = Modifier.width(160.dp))
            Text(message, style = RoundtableType.bodySub13, color = roundtableColors.ink, modifier = Modifier.weight(1f))
        } else {
            Text("${time.substringAfter('T')} · ${entry.level.label} · ${entry.category.code}", style = RoundtableType.bodySub13,
                color = color, maxLines = 1, overflow = TextOverflow.Ellipsis)
            Text(message, style = RoundtableType.rowName15, color = roundtableColors.ink, maxLines = 3, overflow = TextOverflow.Ellipsis)
        }
        Text(listOfNotNull(entry.tableContext?.let { "table ${it.take(10)}…" }, entry.operationId?.let { "op ${it.take(8)}…" }, entry.endpoint).joinToString(" · "),
            style = RoundtableType.bodySub13, color = roundtableColors.ink(32), maxLines = 1, overflow = TextOverflow.Ellipsis)
        HorizontalDivider(Modifier.padding(top = 9.dp), color = roundtableColors.ink(10))
    }
}

@Composable
private fun EventDetails(entry: RoundtableDeveloperLogEntry, send: (RoundtableDeveloperLogCommand) -> Unit, modifier: Modifier) {
    Column(modifier.verticalScroll(rememberScrollState()).padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            LogAction("Close details", "developer_log_detail_close", { send(RoundtableDeveloperLogCommand.Inspect(null)) })
            LogAction("Copy entry", "developer_log_detail_copy", { send(RoundtableDeveloperLogCommand.CopyEntry(entry.key)) })
        }
        Text(entry.summary, style = RoundtableType.rowName16, color = roundtableColors.ink)
        if (entry.operationId != null || entry.txid != null || entry.tableContext != null) LogAction("Show related", "developer_log_related",
            { send(RoundtableDeveloperLogCommand.Related(entry.key)) })
        SelectionContainer {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                DetailField("Time (UTC)", entry.timestamp.ifEmpty { formatDeveloperLogDate(entry.timestampUnixMs) })
                DetailField("Level · category", "${entry.level.label} · ${entry.category.code}")
                DetailField("Event", entry.event)
                DetailField("Outcome", entry.outcome)
                DetailField("Evidence", entry.evidence)
                DetailField("Table", entry.tableContext)
                DetailField("Endpoint", entry.endpoint)
                DetailField("Transaction", entry.txid)
                DetailField("Operation", entry.operationId)
                DetailField("Parent operation", entry.parentOperationId)
                DetailField("Root operation", entry.rootOperationId)
                DetailField("Trigger", entry.trigger)
                DetailField("Scheme", entry.scheme)
                DetailField("Signing session", entry.signingSessionId)
                DetailField("Formation candidate", entry.formationCandidateId)
                DetailField("Nostr event", entry.nostrEventId)
                DetailField("Subscription", entry.subscriptionId)
                DetailField("Connection", entry.connectionId)
                DetailField("Run · sequence · schema", "${entry.runId} · ${entry.sequence} · v${entry.schemaVersion}")
                DetailField("Revision", entry.revision?.toString())
                DetailField("Structured fields (JSON)", entry.fieldsJson)
            }
        }
        if (entry.truncatedFields.isNotEmpty()) Text("Shortened fields: ${entry.truncatedFields.joinToString()}", style = RoundtableType.bodySub13, color = roundtableColors.ink(45))
    }
}

@Composable
private fun DetailField(label: String, value: String?) {
    if (value.isNullOrEmpty()) return
    Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
        Text(label, style = RoundtableType.bodySub13, color = roundtableColors.ink(45))
        Text(value, style = RoundtableType.monoInput, color = roundtableColors.ink(75), modifier = Modifier.fillMaxWidth())
    }
}

@Composable
private fun LogAction(label: String, tag: String, action: () -> Unit, enabled: Boolean = true, caret: Boolean? = null) {
    val color = if (enabled) roundtableColors.accent else roundtableColors.ink(25)
    val modifier = Modifier.rtClickable(action, enabled = enabled, testTag = tag).heightIn(min = 40.dp)
    if (caret == null) {
        Text(label, style = RoundtableType.textPill13, color = color, modifier = modifier.wrapContentHeight())
    } else Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        // One line, shortened in the middle (endpoints are long), so the arrow always has its place.
        Text(label, style = RoundtableType.textPill13, color = color, maxLines = 1, overflow = TextOverflow.MiddleEllipsis,
            modifier = Modifier.weight(1f, fill = false))
        Spacer(Modifier.width(7.dp))
        DisclosureCaret(open = caret, color = color)
    }
}
@Composable
private fun LogMenu(label: String, tag: String, options: List<Pair<String, () -> Unit>>, enabled: Boolean = true) {
    var open by remember { mutableStateOf(false) }
    Box {
        LogAction(label, tag, { open = true }, enabled, caret = open && enabled)
        DropdownMenu(open && enabled, { open = false }) {
            options.forEach { (text, action) -> DropdownMenuItem(text = { Text(text) }, onClick = { open = false; action() }) }
        }
    }
}

/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable.ui.screens

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.roundtable.*
import org.roundtable.ui.components.*
import org.roundtable.ui.platform.developerLogUtcOffset
import org.roundtable.ui.platform.formatDeveloperLogClock
import org.roundtable.ui.platform.formatDeveloperLogDate
import org.roundtable.ui.platform.formatDeveloperLogDay
import org.roundtable.ui.platform.platformDialogProperties
import org.roundtable.ui.platform.rememberPlatformResumed
import org.roundtable.ui.shell.LocalRoundtableLayout
import org.roundtable.ui.shell.RoundtableLayout
import org.roundtable.ui.theme.RoundtableColors
import org.roundtable.ui.theme.RoundtableType
import org.roundtable.ui.theme.roundtableColors

val LocalDeveloperLogAvailable = staticCompositionLocalOf { false }

/** One log line: the mono face at 12.5 on a 20 line, so a screen holds about thirty. */
private val LogLine = RoundtableType.monoValue13.copy(fontSize = 12.5.sp, lineHeight = 20.sp)
private val LogSmall = RoundtableType.monoValue13.copy(fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 0.06.em)

/** The four switches a console has. DEBUG and TRACE are both "Verbose". */
private enum class LevelSwitch(val label: String, val tag: String) {
    ERRORS("Errors", "errors"), WARNINGS("Warnings", "warnings"), INFO("Info", "info"), VERBOSE("Verbose", "verbose");

    val levels: Set<RoundtableDeveloperLogLevel> get() = when (this) {
        ERRORS -> setOf(RoundtableDeveloperLogLevel.ERROR)
        WARNINGS -> setOf(RoundtableDeveloperLogLevel.WARN)
        INFO -> setOf(RoundtableDeveloperLogLevel.INFO)
        VERBOSE -> setOf(RoundtableDeveloperLogLevel.DEBUG, RoundtableDeveloperLogLevel.TRACE)
    }
}

/** The lowest level the journal must return for [switches]; it has no way to skip a level in between. */
private fun minimumLevel(switches: Set<LevelSwitch>): RoundtableDeveloperLogLevel? = when {
    LevelSwitch.VERBOSE in switches -> null
    LevelSwitch.INFO in switches -> RoundtableDeveloperLogLevel.INFO
    LevelSwitch.WARNINGS in switches -> RoundtableDeveloperLogLevel.WARN
    else -> RoundtableDeveloperLogLevel.ERROR
}

private fun switchesFor(minimum: RoundtableDeveloperLogLevel?): Set<LevelSwitch> = when (minimum) {
    null, RoundtableDeveloperLogLevel.TRACE, RoundtableDeveloperLogLevel.DEBUG -> LevelSwitch.entries.toSet()
    RoundtableDeveloperLogLevel.INFO -> setOf(LevelSwitch.ERRORS, LevelSwitch.WARNINGS, LevelSwitch.INFO)
    RoundtableDeveloperLogLevel.WARN -> setOf(LevelSwitch.ERRORS, LevelSwitch.WARNINGS)
    RoundtableDeveloperLogLevel.ERROR -> setOf(LevelSwitch.ERRORS)
}

/** The tabs under the toolbar: each is a view of the same journal by where a line comes from. */
private val SourceTabs: List<Pair<String, List<RoundtableDeveloperLogCategory>>> = listOf(
    "All" to emptyList(),
    "Relays" to listOf(RoundtableDeveloperLogCategory.NOSTR_CONNECTION, RoundtableDeveloperLogCategory.NOSTR_SUBSCRIPTION, RoundtableDeveloperLogCategory.NOSTR_DELIVERY),
    "Wallet" to listOf(RoundtableDeveloperLogCategory.BITCOIN_WALLET),
    "Chain" to listOf(RoundtableDeveloperLogCategory.BITCOIN_BACKEND),
    "Formation" to listOf(RoundtableDeveloperLogCategory.ROUNDTABLE_FORMATION),
    "Signing" to listOf(RoundtableDeveloperLogCategory.ROUNDTABLE_SIGNING),
    "App" to listOf(RoundtableDeveloperLogCategory.APP_RUNTIME),
)

private fun RoundtableColors.sourceDot(source: RoundtableLogSource): Color = when (source) {
    RoundtableLogSource.RELAY -> busy1
    RoundtableLogSource.CHAIN -> busy2
    RoundtableLogSource.WALLET -> busy3
    RoundtableLogSource.FORMATION -> busy0
    RoundtableLogSource.SIGNING -> busy4
    RoundtableLogSource.APP -> ink(60)
}

/** What the list draws: a run heading, a line, or a payment's heading with its lines under it. */
private sealed interface Shown {
    val key: String
    data class Run(val row: RoundtableLogRow.Run) : Shown { override val key get() = row.key }
    data class Line(val line: RoundtableLogLine, val child: Boolean, val group: Boolean, val open: Boolean) : Shown {
        override val key get() = (if (child) "c:" else if (group) "g:" else "l:") + line.key
    }
}

/**
 * The journal as a console: one line per event, oldest first, following the newest. Opening a
 * line shows what it recorded. Filters and search are answered by the retained journal, never by
 * hiding rows already on screen; the level switches only decide which levels are asked for.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
fun DeveloperLogScreen(state: RoundtableDeveloperLogUiState, network: String, onAction: (RoundtableAction) -> Unit,
    setupSnapshot: RoundtableSnapshot? = null, setupTableId: String? = null) {
    val resumed by rememberPlatformResumed()
    val send: (RoundtableDeveloperLogCommand) -> Unit = { onAction(RoundtableAction.DeveloperLog(it)) }
    LaunchedEffect(resumed) { send(RoundtableDeveloperLogCommand.Resumed(resumed)) }
    DisposableEffect(Unit) { onDispose { send(RoundtableDeveloperLogCommand.Resumed(false)) } }
    var advanced by rememberSaveable { mutableStateOf(false) }
    val setup = setupSnapshot?.formationDiagnosticSnapshot()
    var showSetup by rememberSaveable(setupTableId, setup?.tableName) { mutableStateOf(false) }
    BrowserViewLayer("log-filters", advanced) { advanced = it }
    BrowserViewLayer("log-setup", showSetup, setup != null) { showSetup = it }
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
    if (advanced) AlertDialog(onDismissRequest = { advanced = false }, containerColor = roundtableColors.bg,
        properties = platformDialogProperties(),
        title = { Text("More filters", color = roundtableColors.ink) },
        text = { Column(Modifier.verticalScroll(rememberScrollState()).dismissOnEscape { advanced = false }) { AdvancedFilters(state, send) } },
        confirmButton = { LogAction("Done", "developer_log_filters_done", { advanced = false }) })

    val colors = roundtableColors
    val wide = LocalRoundtableLayout.current == RoundtableLayout.WIDE
    // The switches the person set. They follow the journal's filter only when something else
    // changed it (Clear filters, Show related), not while their own change is on its way there.
    var switches by rememberSaveable { mutableStateOf(switchesFor(state.filter.minimumLevel).map { it.name }) }
    var askedFor by rememberSaveable { mutableStateOf(state.filter.minimumLevel?.name) }
    LaunchedEffect(state.filter.minimumLevel) {
        if (state.filter.minimumLevel?.name != askedFor) {
            askedFor = state.filter.minimumLevel?.name
            switches = switchesFor(state.filter.minimumLevel).map { it.name }
        }
    }
    val on = remember(switches) { switches.map(LevelSwitch::valueOf).toSet() }
    val levels = remember(on) { on.flatMap { it.levels }.toSet() }
    val rows = remember(state.entries, levels) { developerLogConsole(state.entries, levels) }
    val opened = remember { mutableStateMapOf<String, Boolean>() }
    val closedGroups = remember { mutableStateMapOf<String, Boolean>() }
    // A line whose relay event is on show is open: the event is inside it.
    fun isOpen(line: RoundtableLogLine) = opened[line.key] == true || state.rawEvent?.key == line.key
    val shown = rows.flatMap { row ->
        when (row) {
            is RoundtableLogRow.Run -> listOf(Shown.Run(row))
            is RoundtableLogRow.Line -> listOf(Shown.Line(row.line, child = false, group = false, open = isOpen(row.line)))
            is RoundtableLogRow.Group -> {
                val open = closedGroups[row.key] != true
                listOf(Shown.Line(row.header, child = false, group = true, open = open)) +
                    if (open) row.children.map { Shown.Line(it, child = true, group = false, open = isOpen(it)) } else emptyList()
            }
        }
    }
    val lineCount = shown.count { it is Shown.Line }

    Column(Modifier.fillMaxSize().background(colors.bg).safeDrawingPadding().testTag("developer_log_screen")) {
        Row(Modifier.fillMaxWidth().padding(start = 24.dp, end = 24.dp, top = 12.dp, bottom = 4.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
            BackLink(onClick = { send(RoundtableDeveloperLogCommand.Close) }, testTag = "developer_log_close")
            Text("Dev logs", style = RoundtableType.title28, color = colors.ink, modifier = Modifier.weight(1f).semantics { heading() })
            NetLabel(network, color = colors.ink(60))
        }
        FlowRow(Modifier.fillMaxWidth().padding(horizontal = 24.dp), horizontalArrangement = Arrangement.spacedBy(18.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp), itemVerticalAlignment = Alignment.CenterVertically) {
            RuledInput(state.filter.search.orEmpty(), { send(RoundtableDeveloperLogCommand.Search(it)) },
                modifier = Modifier.weight(1f).widthIn(min = 220.dp), placeholder = "Search: an event, a txid, a table",
                style = RuledInputStyle.LABEL44, testTag = "developer_log_search")
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
                LevelSwitch.entries.forEach { switch ->
                    LevelPill(switch.label, switch in on, wide, "developer_log_level_${switch.tag}") {
                        val next = if (switch in on) on - switch else on + switch
                        switches = next.map { it.name }
                        val minimum = minimumLevel(next)
                        if (minimum != state.filter.minimumLevel) {
                            askedFor = minimum?.name
                            send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(minimumLevel = minimum)))
                        }
                    }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(18.dp), verticalAlignment = Alignment.CenterVertically) {
                Row(Modifier.rtClickable({ send(RoundtableDeveloperLogCommand.Pause(!state.paused)) }, testTag = "developer_log_pause").heightIn(min = 40.dp),
                    horizontalArrangement = Arrangement.spacedBy(7.dp), verticalAlignment = Alignment.CenterVertically) {
                    Box(Modifier.size(8.dp).border(1.dp, colors.accentText, CircleShape).background(if (state.paused) Color.Transparent else colors.accentText, CircleShape))
                    Text(if (state.paused) "Paused" else "Live", style = RoundtableType.textPill13, color = colors.accentText)
                }
                LogAction("Copy", "developer_log_copy", { send(RoundtableDeveloperLogCommand.CopyVisible) }, state.entries.isNotEmpty())
                LogMenu(if (state.exportPending) "Exporting…" else "Export", "developer_log_export", listOf(
                    "JSONL with metadata" to { send(RoundtableDeveloperLogCommand.Export(RoundtableDeveloperLogFormat.JSONL)) },
                    "Readable .log with metadata" to { send(RoundtableDeveloperLogCommand.Export(RoundtableDeveloperLogFormat.TEXT)) },
                    "Diagnostic bundle .zip" to { send(RoundtableDeveloperLogCommand.Export(RoundtableDeveloperLogFormat.BUNDLE)) },
                ), !state.exportPending)
            }
        }
        FlowRow(Modifier.fillMaxWidth().padding(horizontal = 24.dp), horizontalArrangement = Arrangement.spacedBy(20.dp),
            itemVerticalAlignment = Alignment.Bottom) {
            SourceTabs.forEach { (label, categories) ->
                val selected = state.filter.categories == categories
                Column(Modifier.rtClickable({ send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(categories = categories))) },
                    testTag = "developer_log_view_${label.lowercase()}").padding(top = 9.dp)) {
                    Text(label, style = RoundtableType.textPill13, color = if (selected) colors.accentText else colors.ink(60))
                    Box(Modifier.padding(top = 7.dp).width(28.dp).height(2.dp).background(if (selected) colors.accent else Color.Transparent))
                }
            }
            Spacer(Modifier.weight(1f))
            LogMenu(state.filter.tableContext?.let { "Table ${it.take(8)}…" } ?: "All tables", "developer_log_table",
                listOf("All tables" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(tableContext = null))) }) +
                    state.tables.map { table -> "Table ${table.take(12)}…" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(tableContext = table))) } })
            LogMenu("More", "developer_log_more", listOfNotNull(
                "More filters…" to { advanced = true },
                if (setup != null) "Setup details…" to { showSetup = true } else null,
                (if (state.capture.level == RoundtableDeveloperLogLevel.TRACE) "Stop recording socket traffic" else "Record socket traffic for 10 minutes") to {
                    send(RoundtableDeveloperLogCommand.Capture(
                        if (state.capture.level == RoundtableDeveloperLogLevel.TRACE) RoundtableDeveloperLogLevel.INFO else RoundtableDeveloperLogLevel.TRACE))
                },
                "Reload" to { send(RoundtableDeveloperLogCommand.Refresh) },
            ), !state.capturePending)
        }
        HorizontalDivider(color = colors.ink(10))
        Column(Modifier.fillMaxWidth().padding(horizontal = 24.dp)) {
            if (state.capture.level == RoundtableDeveloperLogLevel.TRACE) state.capture.expiresUnixMs?.let { expiry ->
                Text("Recording socket traffic until ${formatDeveloperLogClock(expiry.toLong()).substringBefore('.')}. Switch Verbose on to see it.",
                    style = RoundtableType.bodySub13, color = colors.ink(60), modifier = Modifier.padding(top = 6.dp))
            }
            if (!state.persistenceHealthy || state.writeFailures > 0u || state.queueDrops > 0u || state.invalidRecords > 0u) {
                Text("The log is ${if (state.persistenceHealthy) "saving" else "not saving"} · ${state.queueDrops} lines dropped · ${state.writeFailures} write failures · ${state.invalidRecords} unreadable records",
                    style = RoundtableType.bodySub13, color = if (state.persistenceHealthy) colors.ink(60) else colors.alarm,
                    modifier = Modifier.padding(top = 6.dp).testTag("developer_log_persistence"))
            }
            state.error?.let { Text(it, style = RoundtableType.bodySub13, color = colors.alarm, modifier = Modifier.padding(top = 6.dp).testTag("developer_log_error")) }
            state.notice?.let { Text(it, style = RoundtableType.bodySub13, color = colors.ink(60), modifier = Modifier.padding(top = 6.dp)) }
        }
        // Oldest first, as a console reads. The list follows the newest line while the person is at
        // the end of it, and stops following once they scroll up or open a line to read it, so
        // nothing moves under them. An opened line stays where it is and its fields open below it.
        val list = rememberLazyListState()
        var follow by remember { mutableStateOf(true) }
        LaunchedEffect(list) {
            snapshotFlow { list.isScrollInProgress to list.canScrollForward }.collect { (moving, more) -> if (moving) follow = !more }
        }
        val newest = state.entries.firstOrNull()?.key
        LaunchedEffect(newest, state.initialized) { if (follow && shown.isNotEmpty()) list.scrollToItem(shown.size) }
        LazyColumn(Modifier.weight(1f).fillMaxWidth().testTag("developer_log_rows"), state = list,
            contentPadding = PaddingValues(top = 6.dp, bottom = 10.dp)) {
            item("older") {
                Box(Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 6.dp)) {
                    if (state.nextBefore != null) LogAction(if (state.loading) "Reading…" else "Load older lines", "developer_log_older",
                        { send(RoundtableDeveloperLogCommand.Older) }, !state.loading)
                    else if (state.initialized && lineCount > 0) Text("Start of the log", style = RoundtableType.bodySub13, color = colors.ink(60))
                }
            }
            if (lineCount == 0) item("empty") {
                Text(when {
                    state.loading || !state.initialized -> "Reading the log…"
                    state.filter.withoutCursors() != DEFAULT_DEVELOPER_LOG_QUERY || on.size < 3 -> "No lines match."
                    else -> "Nothing has been logged yet."
                }, style = RoundtableType.bodySub13, color = colors.ink(60),
                    modifier = Modifier.padding(horizontal = 24.dp, vertical = 24.dp).testTag("developer_log_empty"))
            }
            items(shown, key = { it.key }) { item ->
                when (item) {
                    is Shown.Run -> RunHeading(item.row)
                    is Shown.Line -> ConsoleLine(item, wide, state.rawEvent?.takeIf { it.key == item.line.key }, send) {
                        if (item.group) closedGroups[item.line.key] = item.open
                        else {
                            opened[item.line.key] = !item.open
                            if (!item.open) follow = false
                            else if (state.rawEvent?.key == item.line.key) send(RoundtableDeveloperLogCommand.RawEvent(null))
                        }
                    }
                }
            }
        }
        HorizontalDivider(color = colors.ink(10))
        FlowRow(Modifier.fillMaxWidth().padding(horizontal = 24.dp, vertical = 9.dp), horizontalArrangement = Arrangement.spacedBy(22.dp)) {
            Text("$lineCount ${if (lineCount == 1) "line" else "lines"} from ${state.entries.size} of ${state.totalMatching} entries",
                style = RoundtableType.footnote12, color = colors.ink(60), modifier = Modifier.testTag("developer_log_count"))
            if (LevelSwitch.VERBOSE !in on) Text("Verbose lines are hidden", style = RoundtableType.footnote12, color = colors.ink(60))
            if (state.suppressedRecords > 0u) Text("${state.suppressedRecords} repeats summarised by the journal", style = RoundtableType.footnote12, color = colors.ink(60))
            Spacer(Modifier.weight(1f))
            state.oldestTimestampUnixMs?.let { oldest ->
                Text("Kept since ${formatDeveloperLogDay(oldest.toLong())} ${formatDeveloperLogClock(oldest.toLong()).substringBefore('.')}. The oldest lines drop off as the log fills.",
                    style = RoundtableType.footnote12, color = colors.ink(60))
            }
            Text("Local time (${developerLogUtcOffset()})", style = RoundtableType.footnote12, color = colors.ink(60))
        }
    }
}

@Composable
private fun LevelPill(label: String, on: Boolean, wide: Boolean, tag: String, click: () -> Unit) {
    val colors = roundtableColors
    Box(Modifier.rtClickable(click, testTag = tag).heightIn(min = if (wide) 30.dp else 40.dp)
        .background(if (on) colors.ink else Color.Transparent, RoundedCornerShape(50))
        .border(1.dp, if (on) colors.ink else colors.ink(24), RoundedCornerShape(50)).padding(horizontal = 11.dp),
        contentAlignment = Alignment.Center) {
        Text(label, style = RoundtableType.textPill13, color = if (on) colors.bg else colors.ink(60))
    }
}

@Composable
private fun RunHeading(row: RoundtableLogRow.Run) {
    val colors = roundtableColors
    val text = listOfNotNull("RoundTable", row.build, row.network, formatDeveloperLogDay(row.timestampUnixMs.toLong())).joinToString(" · ").uppercase()
    Row(Modifier.fillMaxWidth().padding(start = 24.dp, end = 24.dp, top = 10.dp, bottom = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.width(16.dp).height(1.dp).background(colors.ink(24)))
        Text(text, style = LogSmall, color = colors.ink(60), maxLines = 1, overflow = TextOverflow.Ellipsis)
        Box(Modifier.weight(1f).height(1.dp).background(colors.ink(24)))
    }
}

@Composable
private fun ConsoleLine(item: Shown.Line, wide: Boolean, raw: RoundtableDeveloperLogRawEvent?,
    send: (RoundtableDeveloperLogCommand) -> Unit, toggle: () -> Unit) {
    val colors = roundtableColors
    val line = item.line
    val loud = line.level == RoundtableDeveloperLogLevel.WARN || line.level == RoundtableDeveloperLogLevel.ERROR
    val text = when (line.level) {
        RoundtableDeveloperLogLevel.ERROR -> colors.alarm
        RoundtableDeveloperLogLevel.WARN -> colors.warn
        RoundtableDeveloperLogLevel.INFO -> colors.ink
        else -> colors.ink(60)
    }
    val quiet = if (loud) text else colors.ink(60)
    val ground = when (line.level) {
        RoundtableDeveloperLogLevel.ERROR -> colors.alarmBg
        RoundtableDeveloperLogLevel.WARN -> colors.warnBg
        else -> Color.Transparent
    }
    val edge = when (line.level) {
        RoundtableDeveloperLogLevel.ERROR -> colors.alarmRule
        RoundtableDeveloperLogLevel.WARN -> colors.warnRule
        else -> Color.Transparent
    }
    val indent = if (item.child) (if (wide) 46.dp else 28.dp) else (if (wide) 24.dp else 14.dp)
    val clock = formatDeveloperLogClock(line.timestampUnixMs.toLong()).let { if (wide) it else it.substringBefore('.') }
    Column(Modifier.fillMaxWidth()) {
        Row(Modifier.fillMaxWidth().background(ground)
            .drawBehind { drawLine(edge, Offset(0f, size.height - 0.5.dp.toPx()), Offset(size.width, size.height - 0.5.dp.toPx()), 1.dp.toPx()) }
            .rtClickable(toggle, testTag = "developer_log_line_${line.key}")
            .padding(start = indent, end = if (wide) 24.dp else 14.dp, top = if (wide) 3.dp else 6.dp, bottom = if (wide) 3.dp else 6.dp)) {
            Box(Modifier.padding(top = 5.dp, end = 6.dp).size(10.dp).rotate(if (item.open) 90f else 0f).drawBehind {
                val stroke = 1.6.dp.toPx()
                drawLine(quiet, Offset(size.width * 0.3f, size.height * 0.15f), Offset(size.width * 0.7f, size.height * 0.5f), stroke, StrokeCap.Round)
                drawLine(quiet, Offset(size.width * 0.7f, size.height * 0.5f), Offset(size.width * 0.3f, size.height * 0.85f), stroke, StrokeCap.Round)
            })
            Text(clock, style = LogLine, color = quiet, modifier = Modifier.width(if (wide) 104.dp else 68.dp))
            Row(Modifier.width(if (wide) 96.dp else 16.dp).height(20.dp), horizontalArrangement = Arrangement.spacedBy(7.dp),
                verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(7.dp).background(colors.sourceDot(line.source), CircleShape))
                if (wide) Text(line.source.label, style = LogLine, color = quiet, maxLines = 1)
            }
            Text(buildAnnotatedString {
                if (loud) withStyle(SpanStyle(fontWeight = FontWeight.Bold, fontSize = 11.sp, letterSpacing = 0.06.em)) {
                    append(if (line.level == RoundtableDeveloperLogLevel.ERROR) "ERROR  " else "WARN  ")
                }
                withStyle(SpanStyle(fontWeight = if (item.group) FontWeight.Bold else FontWeight.Medium)) { append(line.message) }
                if (line.detail.isNotEmpty()) withStyle(SpanStyle(color = quiet)) { append("  " + line.detail) }
            }, style = LogLine, color = text, modifier = Modifier.weight(1f))
            if (line.count > 1) Text("×${line.count}", style = LogLine.copy(fontSize = 11.sp, lineHeight = 18.sp),
                color = if (colors.isDark) Color(0xFFD5CCFB) else Color(0xFF4C36B5),
                modifier = Modifier.padding(start = 10.dp, top = 1.dp).background(if (colors.isDark) Color(0xFF2A2147) else Color(0xFFECE7FD), RoundedCornerShape(9.dp))
                    .padding(horizontal = 7.dp))
            if (wide && line.elapsed.isNotEmpty()) Text(line.elapsed, style = LogLine, color = quiet, textAlign = TextAlign.End,
                modifier = Modifier.padding(start = 14.dp).widthIn(min = 56.dp))
        }
        val reveal = remember { BringIntoViewRequester() }
        // Opened at the foot of the screen, the fields would be below it: bring them into view.
        if (item.open && !item.group) LaunchedEffect(Unit) { reveal.bringIntoView() }
        if (item.open && !item.group) Column(Modifier.fillMaxWidth().bringIntoViewRequester(reveal)
            .padding(start = indent + 16.dp, end = if (wide) 24.dp else 14.dp, top = 2.dp, bottom = 8.dp)
            .background(colors.surf)
            .drawBehind { drawLine(colors.accent, Offset(1.dp.toPx(), 0f), Offset(1.dp.toPx(), size.height), 2.dp.toPx()) }
            .padding(start = 14.dp, end = 14.dp, top = 9.dp, bottom = 6.dp).testTag("developer_log_fields_${line.key}")) {
            SelectionContainer {
                Column {
                    line.fields.forEach { field ->
                        Row(horizontalArrangement = Arrangement.spacedBy(14.dp)) {
                            Text(field.key, style = LogLine, color = colors.accentText, modifier = Modifier.width(if (wide) 170.dp else 112.dp))
                            Text(field.value, style = LogLine, color = colors.ink, modifier = Modifier.weight(1f))
                        }
                    }
                }
            }
            if (line.nostrEventId != null) RawEventBlock(line, raw, send)
            Row(horizontalArrangement = Arrangement.spacedBy(18.dp)) {
                LogAction("Copy line", "developer_log_line_copy", { send(RoundtableDeveloperLogCommand.CopyEntry(line.key)) })
                LogAction("Copy as JSON", "developer_log_line_json", { send(RoundtableDeveloperLogCommand.CopyJson(line.key)) })
                LogAction("Show related lines", "developer_log_related", { send(RoundtableDeveloperLogCommand.Related(line.key)) })
            }
        }
    }
}

/**
 * What the table message behind a line said, decrypted, inside the opened line: closed until
 * asked for. The engine holds the last messages' contents in memory only, so an older line, or
 * one from before a reload, has none to show.
 */
@Composable
private fun RawEventBlock(line: RoundtableLogLine, raw: RoundtableDeveloperLogRawEvent?, send: (RoundtableDeveloperLogCommand) -> Unit) {
    val colors = roundtableColors
    val open = raw != null
    Row(Modifier.rtClickable({ send(RoundtableDeveloperLogCommand.RawEvent(if (open) null else line.key)) },
        testTag = "developer_log_raw_event").heightIn(min = 32.dp).padding(top = 6.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
        Box(Modifier.size(10.dp).rotate(if (open) 90f else 0f).drawBehind {
            val stroke = 1.6.dp.toPx()
            drawLine(colors.accentText, Offset(size.width * 0.3f, size.height * 0.15f), Offset(size.width * 0.7f, size.height * 0.5f), stroke, StrokeCap.Round)
            drawLine(colors.accentText, Offset(size.width * 0.7f, size.height * 0.5f), Offset(size.width * 0.3f, size.height * 0.85f), stroke, StrokeCap.Round)
        })
        Text("Message contents (decrypted)", style = LogLine, color = colors.accentText)
    }
    if (raw == null) return
    val json = raw.json
    if (json == null) {
        Text("This message's contents are not held. They are kept in memory for the current session only, and only for the most recent messages.",
            style = RoundtableType.bodySub13, color = colors.ink(60), modifier = Modifier.padding(top = 2.dp, bottom = 4.dp).testTag("developer_log_raw_event_gone"))
        return
    }
    Column(Modifier.fillMaxWidth().padding(top = 2.dp).background(colors.bg).border(1.dp, colors.ink(10))) {
        SelectionContainer {
            Text(json, style = LogLine, color = colors.ink, modifier = Modifier.fillMaxWidth().heightIn(max = 280.dp)
                .verticalScroll(rememberScrollState()).padding(horizontal = 12.dp, vertical = 8.dp).testTag("developer_log_raw_event_json"))
        }
    }
    Text("Held in memory only. Not saved to the log and not included in exports.", style = RoundtableType.footnote12, color = colors.ink(60),
        modifier = Modifier.padding(top = 6.dp))
    LogAction("Copy contents", "developer_log_raw_event_copy", { send(RoundtableDeveloperLogCommand.CopyRawEvent) })
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AdvancedFilters(state: RoundtableDeveloperLogUiState, send: (RoundtableDeveloperLogCommand) -> Unit) {
    var since by remember(state.filter.sinceUnixMs) { mutableStateOf(state.filter.sinceUnixMs?.let(::formatDeveloperLogDate).orEmpty()) }
    var until by remember(state.filter.untilUnixMs) { mutableStateOf(state.filter.untilUnixMs?.let(::formatDeveloperLogDate).orEmpty()) }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(18.dp)) {
        LogMenu(state.filter.endpoint?.let { serverName(it) } ?: "All servers", "developer_log_endpoint",
            listOf("All servers" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(endpoint = null))) }) +
                state.endpoints.map { endpoint -> (serverName(endpoint) ?: endpoint) to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(endpoint = endpoint))) } })
        LogMenu(state.filter.scheme ?: "All schemes", "developer_log_scheme",
            listOf("All schemes" to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(scheme = null))) }) +
                listOf("script", "musig2", "frost").map { scheme -> scheme to { send(RoundtableDeveloperLogCommand.Filter(state.filter.copy(scheme = scheme))) } })
        LogAction("Clear filters", "developer_log_clear", { send(RoundtableDeveloperLogCommand.Filter(DEFAULT_DEVELOPER_LOG_QUERY)) })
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

@Composable
private fun LogAction(label: String, tag: String, action: () -> Unit, enabled: Boolean = true, caret: Boolean? = null) {
    val color = if (enabled) roundtableColors.accentText else roundtableColors.ink(25)
    val modifier = Modifier.rtClickable(action, enabled = enabled, testTag = tag).heightIn(min = 40.dp)
    if (caret == null) {
        Text(label, style = RoundtableType.textPill13, color = color, modifier = modifier.wrapContentHeight())
    } else Row(modifier, verticalAlignment = Alignment.CenterVertically) {
        // One line, shortened in the middle (server names are long), so the arrow always has its place.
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

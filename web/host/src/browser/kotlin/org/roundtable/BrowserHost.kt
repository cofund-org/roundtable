/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.PosixFilePermissions
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * The browser's host: what Android's application class and the desktop's `main` put together,
 * for the engine's worker. It owns the wallet's folders in the origin's private storage, the
 * workspace (every table of this installation), the coordinator that tells the workspace
 * whether a person is looking, and the view model the screens are drawn from. The page holds
 * none of this: it shows what the view model publishes and sends back what the person does.
 *
 * One host may own a wallet's folders at a time. The table catalog's lease enforces that: a
 * second worker on the same origin and network fails to construct the workspace.
 */
internal class BrowserHost(
    val network: RoundtableBitcoinNetwork,
    private val relayUrls: String,
    electrumEndpoint: String,
    /** The relays tables form over; none means the app's own defaults. */
    private val formationRelayUrls: String?,
    private val scope: CoroutineScope,
    returningToProposal: Boolean = false,
    /**
     * Set on a page that holds tables on two networks: Post-quantum tables live on Shrincsnet,
     * reached at this Electrum endpoint, beside [network]'s (RoundtableNetworkWorkspaces).
     */
    shrincsnetElectrum: String? = null,
) {
    private val proposalReturn = if (returningToProposal) CompletableDeferred<Unit>() else null
    private val firstCatalog = CompletableDeferred<Unit>()

    fun releaseInitialChainPoll() { firstCatalog.complete(Unit) }

    private suspend fun awaitFirstCatalog() {
        if (!firstCatalog.isCompleted && withTimeoutOrNull(2_500L) { firstCatalog.await() } == null)
            releaseInitialChainPoll()
    }

    fun finishProposalReturn() { proposalReturn?.complete(Unit) }

    // Give a returning user a chance to open their proposal before the first
    // full address scan occupies the browser worker.
    private suspend fun awaitProposalReturn() {
        val pending = proposalReturn ?: return
        if (!pending.isCompleted && withTimeoutOrNull(2_500L) { pending.await() } == null) finishProposalReturn()
    }

    private val root = privateDirectory(File("/roundtable/${network.wireName}"))
    private val initialOpen = MutableStateFlow(RoundtableHostToPage.Opening(opened = false, failed = false))
    val opening = initialOpen.asStateFlow()

    /**
     * One network's workspace, in that network's own folder: its own catalog and lease, vault,
     * invitation imports and runtime. A staged invitation copy has no recovery authority and
     * never survives a start.
     */
    private fun workspace(network: RoundtableBitcoinNetwork, electrumEndpoint: String, primary: Boolean): V3RoundtableWorkspace {
        val home = privateDirectory(File("/roundtable/${network.wireName}"))
        val vault = privateDirectory(File(home, "secret-vault"))
        val imports = InvitationImportStore(privateDirectory(File(home, "invitation-imports"))).also { it.clear() }
        return V3RoundtableWorkspace(
            runtimeHome = privateDirectory(File(home, "runtime")),
            configuration = if (formationRelayUrls.isNullOrBlank()) RoundtableRuntimeConfiguration.parse(network, relayUrls, electrumEndpoint)
                else RoundtableRuntimeConfiguration.parse(network, relayUrls, electrumEndpoint, formationRelayUrls),
            custody = BrowserPreviewCustody(vault),
            invitationImports = imports,
            scope = scope,
            custodyFor = { purpose -> BrowserPreviewCustody(vault, purpose) },
            retainWalletsInBackground = true,
            beforeInitialChainPoll = if (primary) ::awaitFirstCatalog else null,
            beforeInitialWalletScan = if (primary) ::awaitProposalReturn else null,
            // The first visible lifecycle already opens and authenticates the catalog. A second
            // resume here would queue another full pass over the same saved members.
            onForegroundOpen = { success ->
                if (primary && !initialOpen.value.opened) initialOpen.value = RoundtableHostToPage.Opening(success, !success)
            },
        )
    }

    /** Whether this page holds tables on two networks. */
    val twoNetworks: Boolean = shrincsnetElectrum != null

    private val composite: RoundtableNetworkWorkspaces? = shrincsnetElectrum?.let { shrincsnet ->
        val secondary = RoundtableBitcoinNetwork.Shrincsnet
        // Opened at start when it has ever held a table here, so its tables run from the start;
        // otherwise on the first Post-quantum table.
        val present = File("/roundtable/${secondary.wireName}/runtime").exists()
        RoundtableNetworkWorkspaces(
            primaryNetwork = network,
            primary = workspace(network, electrumEndpoint, primary = true),
            secondaryNetwork = secondary,
            secondary = if (present) workspace(secondary, shrincsnet, primary = false) else null,
            openSecondary = { workspace(secondary, shrincsnet, primary = false) },
            scope = scope,
        )
    }

    val repository: MultiTableRoundtableRepository = composite ?: workspace(network, electrumEndpoint, primary = true)

    /** The network of a table this page holds: its own on a two-network page, else the page's. */
    fun networkOf(tableId: String): RoundtableBitcoinNetwork = composite?.networkOf(tableId) ?: network

    /**
     * Where a chosen recovery file waits while the person types their words. Made after the
     * workspace holds the wallet's lease, and emptied at every start: an abandoned copy restores nothing.
     */
    val restoreStaging: File = privateDirectory(File(root, "restore-staging")).also { staging ->
        staging.listFiles()?.forEach { Files.deleteIfExists(it.toPath()) }
    }

    private val coordinator = RoundtableActiveCeremonyCoordinator(
        snapshots = repository.executionSnapshots,
        repositoryForeground = repository::onForeground,
        repositoryBackground = repository::onBackground,
        serviceController = null,
        scope = scope,
        runtimeState = repository.runtimeState,
        repositoryUiVisibility = repository::onUiVisibilityChanged,
    ).also { it.start() }

    /**
     * The page says whether a person can see it. The wallet works on its tables only while one
     * can: a browser gives a hidden page no promise of running.
     */
    fun pageVisible(visible: Boolean) {
        // A verbose line in the developer log: work stops while the tab is hidden, and a gap in the log should say why.
        scope.launch { runCatching { repository.developerLogLifecycle(if (visible) "app.foreground" else "app.background") } }
        if (visible) coordinator.onUiForeground() else {
            releaseInitialChainPoll()
            finishProposalReturn()
            coordinator.onUiBackground()
        }
    }

    val viewModel = RoundtableViewModel(repository, coordinator, ::nativeSoftwareCustodyMint,
        ::nativeSoftwareCustodyFromWords, canEditWalletRelays = false)

    /** Asks the Mutinynet faucet for a new table's first coins. Does nothing on any other network. */
    val airdrop = MutinynetAirdrop(
        if (network == RoundtableBitcoinNetwork.Mutinynet) MutinynetAirdropStore(privateDirectory(File(root, "mutinynet-airdrop"))) else null,
        scope) { table, amount, outcome -> repository.developerLogFaucet(table, amount, outcome) }

    private companion object {
        private val PRIVATE = PosixFilePermissions.fromString("rwx------")

        /** A folder of the wallet's own, made one level at a time as the native apps make theirs. */
        fun privateDirectory(directory: File): File {
            val path = directory.toPath()
            if (!Files.exists(path, LinkOption.NOFOLLOW_LINKS)) {
                directory.parentFile?.let { parent -> if (!Files.exists(parent.toPath(), LinkOption.NOFOLLOW_LINKS)) privateDirectory(parent) }
                Files.createDirectory(path, PosixFilePermissions.asFileAttribute(PRIVATE))
            }
            check(Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) { "The wallet's storage is not a folder" }
            return directory
        }
    }
}

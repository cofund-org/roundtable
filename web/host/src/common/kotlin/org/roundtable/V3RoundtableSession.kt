/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import kotlinx.coroutines.ensureActive

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.attribute.PosixFilePermissions
import java.security.SecureRandom
import org.roundtable.engine.*
import org.roundtable.platform.capturePlatformDescriptor
import org.roundtable.platform.withPlatformReadDescriptor
import org.roundtable.platform.withPlatformWriteDescriptor

internal class NativeV3RoundtableSessionFactory(
    private val runtimeHome: File,
    private val configuration: RoundtableRuntimeConfiguration,
    private val originalCustody: RoundtableRuntimeCustody,
    private val imports: InvitationImportStore,
    private val custodyFor: ((RoundtableSecretPurpose) -> RoundtableRuntimeCustody)? = null,
    private val fixedTarget: V3RoundtableSessionTarget? = null,
    private val registryHome: File = checkNotNull(runtimeHome.parentFile),
    private val beforeSessionDelivery: (RoundtableEnvelopeResponseBody) -> Unit = {},
    private val beforeFactorySetupDelivery: (RoundtableEnvelopeResponseBody) -> Unit = {},
) : V3RoundtableSessionFactory {
    private val lifecycleCalls by lazy { NativeSessionLifecycleCalls(beforeSessionDelivery) }
    private val setupCalls by lazy { NativeSessionLifecycleCalls(beforeFactorySetupDelivery) }

    /** Native jobs still own attempt accounting and drain. No public result
     * carries a session or proves that a destination is empty or safe to retry.
     */
    private suspend fun lifecycle(
        action: RoundtableSessionLifecycleAction, now: ULong, execution: BrowserExecutionHandle,
        originals: List<Any> = emptyList(),
        perform: suspend () -> V3RoundtableSession?,
    ): V3RoundtableSession? {
        val caller = kotlinx.coroutines.currentCoroutineContext().also { it.ensureActive() }
        val resources = SessionLifecycleResources(listOf(this) + originals)
        val call = try { lifecycleCalls.admit(action, resources, now, caller) }
            catch (failure: Throwable) { resources.release();throw failure }
        var value: V3RoundtableSession? = null
        var delivered = false
        try {
            val result = perform()
            value = result
            caller.ensureActive()
            // Includes preparation and private log attachment; never renew an
            // expired open request just because the native job has finished.
            if (!execution.isCurrent()) throw java.util.concurrent.TimeoutException("The original session request expired")
            val facts = when(action) {
                is RoundtableSessionLifecycleAction.Open -> RoundtableSessionLifecycleResult.Opened(result != null)
                is RoundtableSessionLifecycleAction.CreateSoftware -> {
                    checkNotNull(result);RoundtableSessionLifecycleResult.Created
                }
                RoundtableSessionLifecycleAction.Restore -> { checkNotNull(result);RoundtableSessionLifecycleResult.Restored }
            }
            lifecycleCalls.finish(call,RoundtableEnvelopeResponseBody.SessionLifecycle(facts)) {
                if (!execution.isCurrent()) throw java.util.concurrent.TimeoutException("The original session request expired")
            }
            delivered = true
            return result
        } catch (failure: Exception) { lifecycleCalls.fail(call,failure) }
        finally {
            try { if (!delivered) value?.close() } finally { lifecycleCalls.release(call) }
        }
    }
    /** Shared metadata wraps one retained factory operation; private values and
     * cleanup remain owned until final delivery. A fault grants no replay.
     */
    private suspend fun <T> factorySetup(
        action: RoundtableFactorySetupAction,
        originals: List<Any> = emptyList(),
        execution: BrowserExecutionHandle? = null,
        dispose: (T) -> Unit = {},
        facts: (T) -> RoundtableFactorySetupResult,
        perform: suspend () -> T,
    ): T {
        val caller = kotlinx.coroutines.currentCoroutineContext().also { it.ensureActive() }
        val resources = SessionLifecycleResources(listOf(this) + originals)
        val call = try { setupCalls.admit(action, resources, caller) }
            catch (failure: Throwable) { resources.release(); throw failure }
        var undelivered: (() -> Unit)? = null
        fun checkDeadline() {
            if (execution != null && !execution.isCurrent())
                throw java.util.concurrent.TimeoutException("The original factory request expired")
        }
        try {
            val result = perform()
            undelivered = { dispose(result) }
            caller.ensureActive()
            checkDeadline()
            setupCalls.finish(call, RoundtableEnvelopeResponseBody.FactorySetup(facts(result)), ::checkDeadline)
            undelivered = null
            return result
        } catch (failure: Exception) { setupCalls.fail(call, failure) }
        finally {
            try { undelivered?.invoke() } finally { setupCalls.release(call) }
        }
    }

    private fun referenceNetwork() = when(configuration.network) {
        RoundtableBitcoinNetwork.Regtest -> RoundtableInvitationNetwork.REGTEST
        RoundtableBitcoinNetwork.Signet -> RoundtableInvitationNetwork.SIGNET
        RoundtableBitcoinNetwork.Mutinynet -> RoundtableInvitationNetwork.MUTINYNET
        RoundtableBitcoinNetwork.Shrincsnet -> RoundtableInvitationNetwork.SHRINCSNET
    }

    private val developerLog = NativeRoundtableDeveloperLog(fixedTarget?.registryHome ?: registryHome)
    override suspend fun developerLogPage(query: RoundtableDeveloperLogQuery) = developerLog.readRetained(query)
    override suspend fun developerLogCapture(level: RoundtableDeveloperLogLevel, table: String?, categories: List<RoundtableDeveloperLogCategory>) = developerLog.captureRetained(level, table, categories)
    override suspend fun developerLogExport(query: RoundtableDeveloperLogQuery) = developerLog.exportRetained(query)
    override fun newOperation(trigger: String, parent: String?, root: String?) = developerLog.newOperation(trigger, parent, root)
    override fun hostEvent(event: String, message: String, table: String?, context: RoundtableOperationContext?) = developerLog.hostEvent(event, message, table, context)
    override suspend fun flushDeveloperLog() = developerLog.flushRetained()
    init { developerLog.reportStartup(configuration.network.wireName, BuildConfig.VERSION_NAME) }
    private suspend fun session(native: BrowserTableSession) = NativeSession(developerLog.attachRetained(native))
    private val selection = if (fixedTarget == null) custodyFor?.let { RoundtableAttemptSelection(runtimeHome, originalCustody, it) } else null
    private var selectorRecoveryAllowed = false
    private fun selected() = fixedTarget?.let { RoundtableAttemptSelection.Selected(null, it.runtimeHome, it.custody) }
        ?: selection?.selected(recoverStaged = selectorRecoveryAllowed) ?: RoundtableAttemptSelection.Selected(null, runtimeHome, originalCustody)
    private val random = SecureRandom()
    private var pendingSoftwareCustody: ByteArray? = null

    @Synchronized override fun offerSoftwareCustody(blob: ByteArray) {
        require(blob.size == TABLE_CUSTODY_BYTES)
        pendingSoftwareCustody?.fill(0)
        pendingSoftwareCustody = blob.copyOf()
    }

    @Synchronized override fun clearSoftwareCustody() {
        pendingSoftwareCustody?.fill(0)
        pendingSoftwareCustody = null
    }

    override suspend fun open(now: ULong, budgetMillis: ULong): V3RoundtableSession? =
        BrowserExecutionHandle(budgetMillis).use { execution ->
            lifecycle(RoundtableSessionLifecycleAction.Open(budgetMillis),now,execution) {
                if (budgetMillis == 0uL) throw BrowserException.Execution(
                    BrowserExecutionStatus.DEADLINE, "Saved table opening deadline expired")
                val job = prepare<BrowserTableOpenJob>(consumeCustody = false) { target, _, capture ->
                    if (layout(target).inspect(RoundtableImplementation.V3) != RoundtableStoredLayout.V3) null
                    else {
                        ensureHome(target)
                        check(target.custody.exists()) { "The table's protected custody is unavailable" }
                        target.custody.withSecretFileDescriptor { capture(BrowserTableOpenJob(nativeHome(target).absolutePath, it, now, execution)) }
                    }
                } ?: return@lifecycle null
                val opened = awaitRoundtableRetainedJob(object : RoundtableRetainedJob<BrowserTableSession> {
                    override fun poll() = job.poll()
                    override fun cancel() = job.cancel()
                    override fun isFinished() = job.isFinished()
                    override fun close() { job.close() }
                }) { it.close() }
                try { session(opened) } catch (failure: Throwable) { opened.close();throw failure }
            }
        }

    override suspend fun create(now: ULong, walletRelayUrls: List<String>, draft: RoundtableTableDraft): V3RoundtableSession {
        check(draft.walletType != RoundtableWalletType.FROST || browserTableFrostAvailable()) { "This build does not support FROST tables" }
        check(draft.walletType != RoundtableWalletType.POST_QUANTUM || configuration.network == RoundtableBitcoinNetwork.Shrincsnet ||
            configuration.network == RoundtableBitcoinNetwork.Regtest) { "Post-quantum tables run only on Shrincsnet" }
        require(tableNameProblem(draft.name) == null) { "The table name is not usable" }
        require(initialMemberNameProblem(draft.initialMemberName) == null) { "The member name is not usable" }
        if (walletRelayUrls.size > 256 || configuration.formationRelayUrls.size > 256)
            throw RoundtableEnvelopeException(RoundtableEnvelopeError.SIZE)
        val walletRelays = RoundtableRuntimeConfiguration.validateWalletRelays(walletRelayUrls).toList()
        val formationRelays = configuration.formationRelayUrls.toList()
        RoundtableRuntimeConfiguration.validateWalletRelays(formationRelays)
        val action = RoundtableSessionLifecycleAction.CreateSoftware(referenceNetwork(),
            RoundtableSessionWalletKind.valueOf(draft.walletType.name), draft.name, draft.initialMemberName,
            draft.members.toUInt(),draft.threshold.toUInt(),formationRelays,walletRelays)
        val offered = takePendingSoftwareCustody()
        try {
            return BrowserExecutionHandle(null).use { execution ->
                checkNotNull(lifecycle(action,now,execution) {
                    val job = checkNotNull(prepare<BrowserTableCreateJob>(consumeCustody = false, offeredCustody = offered) { target, captured, capture ->
                        layout(target).inspect(RoundtableImplementation.V3)
                        ensureHome(target);ensureCustody(target,captured)
                        target.custody.withSecretFileDescriptor {
                            capture(BrowserTableCreateJob(nativeHome(target).absolutePath, network(), it,
                                draft.name, draft.initialMemberName, draft.members.toUInt(), draft.threshold.toUInt(),
                                formationRelays, walletRelays, now, draft.walletType.toNative(), execution))
                        }
                    })
                    awaitCreation(job)
                })
            }
        } finally { offered?.fill(0) }
    }

    private suspend fun awaitCreation(job: BrowserTableCreateJob): V3RoundtableSession {
        val created = awaitRoundtableRetainedJob(object : RoundtableRetainedJob<BrowserTableSession> {
            override fun poll() = job.poll()
            override fun cancel() = job.cancel()
            override fun isFinished() = job.isFinished()
            override fun close() { job.close() }
        }) { it.close() }
        return try { session(created) } catch (failure: Throwable) { created.close(); throw failure }
    }

    override suspend fun restore(now: ULong, archiveFile: File): V3RoundtableSession = restoreExcluding(now, archiveFile, emptySet())

    override suspend fun restoreExcluding(now: ULong, archiveFile: File, retainedWallets: Set<String>): V3RoundtableSession {
        val originalArchive = archiveFile.absoluteFile
        val offered = takePendingSoftwareCustody()
        try {
            return BrowserExecutionHandle(null).use { execution ->
                checkNotNull(lifecycle(RoundtableSessionLifecycleAction.Restore,now,execution,listOf(originalArchive)) {
                    val job = checkNotNull(prepare<BrowserTableRestoreJob>(consumeCustody = false, offeredCustody = offered) { target, captured, capture ->
                        layout(target).inspect(RoundtableImplementation.V3)
                        ensureHome(target);ensureCustody(target,captured)
                        val wallet = try {
                            target.custody.withSecretFileDescriptor { custodyFd ->
                                withPlatformReadDescriptor(originalArchive) { archiveFd -> browserRecoveryWalletId(custodyFd, archiveFd, network()) }
                            }
                        } catch (failure: Exception) {
                            if (roundtableNativeInvalidInputDetails(failure) == "the recovery file belongs to a different Bitcoin network")
                                throw RoundtableRecoveryFileRefused(RecoveryFileRefusal.WRONG_NETWORK)
                            throw failure
                        }
                        if (wallet in retainedWallets) throw RoundtableRecoveryFileRefused(RecoveryFileRefusal.EXISTING_SEAT)
                        // The original owned staging path stays private. Native captures
                        // each descriptor synchronously before its lender returns.
                        target.custody.withSecretFileDescriptor { custodyFd ->
                            withPlatformReadDescriptor(originalArchive) { archiveFd ->
                                capture(BrowserTableRestoreJob(nativeHome(target).absolutePath, custodyFd, archiveFd, now, execution))
                            }
                        }
                    })
                    val adapter = object : RoundtableImportJob<BrowserTableSession> {
                        override fun poll() = job.poll()
                        override fun cancel() = job.cancel()
                        override fun isFinished() = job.isFinished()
                        override fun outcome() = when(job.outcome()) {
                            BrowserTableRestoreOutcome.NOT_STARTED -> RoundtableImportOutcome.NOT_STARTED
                            BrowserTableRestoreOutcome.MAY_HAVE_STARTED -> RoundtableImportOutcome.MAY_HAVE_STARTED
                            BrowserTableRestoreOutcome.COMPLETED -> RoundtableImportOutcome.COMPLETED
                        }
                        override fun close() { job.close() }
                    }
                    val restored = awaitRoundtableImport(adapter) { it.close() }
                    try { session(restored) } catch (failure: Throwable) { restored.close();throw failure }
                })
            }
        } finally { offered?.fill(0) }
    }

    private inner class Invitation(val file: File) : AutoCloseableInvitation {
        override fun close() { imports.deleteOwned(file) }
    }

    override fun spoolInvitation(descriptor: Int): AutoCloseableInvitation {
        val artifact = imports.createEmptyArtifact()
        try {
            // Both arguments are bare Ints at a raw-fd native boundary. Name the destination so
            // source and destination stay distinguishable: transposing them would write the
            // invitation back into the SENDER's descriptor and read the table's bytes out of the
            // still-empty artifact. Order matches roundtable.rs
            // `mdk_mobile_roundtable_spool_invitation_attachment(source, destination)`.
            withPlatformWriteDescriptor(artifact) { attachment ->
                browserRoundtableSpoolInvitationAttachment(descriptor, attachment)
            }
            return Invitation(artifact)
        } catch (failure: Throwable) {
            imports.deleteOwned(artifact)
            throw failure
        }
    }

    override suspend fun openInvitation(descriptor: Int): V3InvitationReview =
        BrowserExecutionHandle(5_000u).use { execution ->
            // Pin the original lender before common admission; its path/descriptor
            // never crosses the public contract. Cleanup closes it before delivery.
            val source = capturePlatformDescriptor(descriptor)
            // The setup call reports a closed failure category only; an invitation for another
            // network is recognized here, while the engine's own refusal is still at hand.
            var wrongNetwork = false
            try {
                factorySetup(RoundtableFactorySetupAction.OpenInvitation(referenceNetwork(), 5_000u),
                    originals = listOf(source), execution = execution, dispose = { it.close() },
                    facts = { RoundtableFactorySetupResult.InvitationOpened }) {
                    try { openInvitationRetained(source, execution) }
                    catch (failure: Exception) {
                        wrongNetwork = roundtableNativeInvalidInputDetails(failure) == "invitation.wrong_network" ||
                            roundtableNativeInvalidInputDetails(failure.cause) == "invitation.wrong_network"
                        throw failure
                    }
                }
            } catch (failure: Exception) {
                if (wrongNetwork && failure !is kotlinx.coroutines.CancellationException) throw RoundtableInvitationWrongNetwork()
                throw failure
            } finally { source.close() }
        }

    private suspend fun openInvitationRetained(source: RoundtableOwnedDescriptor, execution: BrowserExecutionHandle): V3InvitationReview {
        val original = kotlinx.coroutines.currentCoroutineContext()
        original.ensureActive()
        var undelivered: V3InvitationReview? = null
        var failure: Throwable? = null
        try {
            val result = source.use {
                var artifact: File? = null
                var openingFailure: Throwable? = null
                try {
                    val job = checkNotNull(prepareRoundtableNativeResource<BrowserTableInvitationOpenJob> { capture ->
                        val destinationFile = imports.createEmptyArtifact().also { artifact = it }
                        withPlatformWriteDescriptor(destinationFile) { destination ->
                            capture(BrowserTableInvitationOpenJob(source.descriptor, destination, network(), execution))
                        }
                    })
                    val opened = awaitRoundtableRetainedJob(object : RoundtableRetainedJob<BrowserTableInvitationReview> {
                        override fun poll() = job.poll()
                        override fun cancel() = job.cancel()
                        override fun isFinished() = job.isFinished()
                        override fun close() { job.close() }
                    }) { it.close() }
                    try {
                        // The digest names exactly the authenticated native bytes.
                        NativeInvitationReview(developerLog.attachRetained(opened), opened.snapshot().attachmentDigest)
                            .also { undelivered = it }
                    } catch (thrown: Throwable) {
                        try { opened.close() } catch (cleanup: Throwable) { thrown.addSuppressed(cleanup) }
                        throw thrown
                    }
                } catch (thrown: Throwable) { openingFailure = thrown; throw thrown }
                finally {
                    // Preparation/native work drained before this reads the
                    // original artifact; even canceled cleanup must finish.
                    try { artifact?.let { captured -> awaitRoundtableHostCleanup {
                        check(imports.deleteOwned(captured)) { "Could not remove the private invitation copy" }
                    } } }
                    catch (cleanup: Throwable) {
                        val primary = openingFailure
                        if (primary == null) throw cleanup else primary.addSuppressed(cleanup)
                    }
                }
            }
            // Cleanup suspends. A cancellation or close failure during that
            // final interval must not leak the otherwise successful review.
            original.ensureActive()
            undelivered = null
            return result
        } catch (thrown: Throwable) { failure = thrown; throw thrown }
        finally {
            try { undelivered?.close() }
            catch (cleanup: Throwable) { val primary = failure; if (primary == null) throw cleanup else primary.addSuppressed(cleanup) }
        }
    }

    override suspend fun decisions(create: Boolean): V3InvitationDecisions? =
        BrowserExecutionHandle(10_000u).use { execution ->
            factorySetup<V3InvitationDecisions?>(
                RoundtableFactorySetupAction.OpenDecisions(referenceNetwork(), create, 10_000u),
                execution = execution,
                dispose = { owner -> try { owner?.close() } finally { selectorRecoveryAllowed = false } },
                facts = { RoundtableFactorySetupResult.DecisionsOpened(it != null) },
            ) {
                check(fixedTarget == null) { "A table-bound factory cannot own the invitation journal" }
                selectorRecoveryAllowed = false
                val provider = custodyFor ?: return@factorySetup null
                val decisionHome = File(runtimeHome.parentFile, "invitation-decisions")
                val job = prepareRoundtableNativeResource<BrowserTableInvitationDecisionsOpenJob> { capture ->
                    val protected = provider(RoundtableSecretPurpose.InvitationDecisionCustody)
                    val hasHome = Files.exists(decisionHome.toPath(), LinkOption.NOFOLLOW_LINKS)
                    val hasCustody = protected.authoritativeStatePresent()
                    check(hasHome || !hasCustody) { "Invitation decision records are missing" }
                    if (hasHome) {
                        check(Files.isDirectory(decisionHome.toPath(), LinkOption.NOFOLLOW_LINKS))
                        check(Files.getPosixFilePermissions(decisionHome.toPath()) == PosixFilePermissions.fromString("rwx------"))
                        if (!hasCustody) check(decisionHome.listFiles()?.isEmpty() == true) { "Invitation decision custody is missing" }
                    }
                    if (!create && !hasCustody) null
                    else {
                        if (!hasHome) {
                            Files.createDirectory(decisionHome.toPath(), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
                            syncDirectory(checkNotNull(decisionHome.parentFile))
                        }
                        if (hasCustody) check(protected.exists()) else protected.createExclusive(96, random::nextBytes)
                        protected.withSecretFileDescriptor {
                            capture(BrowserTableInvitationDecisionsOpenJob(decisionHome.absolutePath, it, network(), execution))
                        }
                    }
                } ?: return@factorySetup null
                val native = awaitRoundtableRetainedJob(object : RoundtableRetainedJob<BrowserTableInvitationDecisions> {
                    override fun poll() = job.poll()
                    override fun cancel() = job.cancel()
                    override fun isFinished() = job.isFinished()
                    override fun close() { job.close() }
                }) { it.close() }
                try {
                    developerLog.attachRetained(native)
                    val owner = NativeInvitationDecisions(native, complete = { decision, decisionId, now, request, invoke ->
                        checkNotNull(prepare<BrowserTableInvitationInstallationJob> { target, offered, capture ->
                            layout(target).inspect(RoundtableImplementation.V3)
                            ensureHome(target)
                            ensureCustody(target, offered)
                            target.custody.withSecretFileDescriptor {
                                capture(invoke { BrowserTableInvitationInstallationJob(decision, decisionId, nativeHome(target).absolutePath, it, now, request) })
                            }
                        })
                    })
                    owner
                } catch (failure: Throwable) { native.close(); throw failure }
            }.also { owner -> if (owner != null) selectorRecoveryAllowed = true }
        }

    override suspend fun stageNewAttempt(retirementId: String) {
        val original = checkNotNull(selection)
        factorySetup(RoundtableFactorySetupAction.StageAttempt(retirementId), originals = listOf(original),
            facts = { RoundtableFactorySetupResult.AttemptStaged(retirementId) }) {
            awaitRoundtableHostEffect { original.stage(retirementId) }
        }
    }

    override suspend fun hasFreshSetup(): Boolean = factorySetup(RoundtableFactorySetupAction.FreshSetup,
        facts = { RoundtableFactorySetupResult.FreshSetup(it) }) {
        awaitRoundtableHostEffect {
            val target = selected()
            target.id != null && layout(target).inspect(RoundtableImplementation.V3) == RoundtableStoredLayout.EMPTY
        }
    }

    /** Selection is resolved once under the caller's retained admission. Never
     * sample a later selection between layout, custody and native construction.
     * Offered bytes belong to this request before its first suspension; drain
     * preparation before wiping them, and never consume a later caller's offer.
     */
    private suspend fun <T : AutoCloseable> prepare(
        consumeCustody: Boolean = true,
        offeredCustody: ByteArray? = null,
        effect: (RoundtableAttemptSelection.Selected, ByteArray?, (T) -> T) -> T?,
    ): T? {
        kotlinx.coroutines.currentCoroutineContext().ensureActive()
        val offered = if (consumeCustody) takePendingSoftwareCustody() else offeredCustody
        try { return prepareRoundtableNativeResource { capture -> effect(selected(), offered, capture) } }
        finally { offered?.fill(0) }
    }

    private fun nativeHome(target: RoundtableAttemptSelection.Selected) = File(target.home, "v3")
    private fun layout(target: RoundtableAttemptSelection.Selected) =
        RoundtableRuntimeLayout(target.home, target.custody, NativeRoundtableTableHomeRecognizer)

    private fun ensureHome(target: RoundtableAttemptSelection.Selected) {
        val home = nativeHome(target)
        if (!home.exists()) {
            Files.createDirectory(home.toPath(), PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")))
            syncDirectory(checkNotNull(home.parentFile))
        }
        check(Files.isDirectory(home.toPath(), LinkOption.NOFOLLOW_LINKS))
        Files.setPosixFilePermissions(home.toPath(), PosixFilePermissions.fromString("rwx------"))
        browserTableBindWalletRegistry(home.absolutePath, (fixedTarget?.registryHome ?: registryHome).absolutePath)
    }

    private fun syncDirectory(directory: File) =
        java.nio.channels.FileChannel.open(directory.toPath(), java.nio.file.StandardOpenOption.READ).use { it.force(true) }

    private fun ensureCustody(target: RoundtableAttemptSelection.Selected, offered: ByteArray?) {
        val custody = target.custody
        if (offered != null) {
            writeTableCustody(custody, offered)
            return
        }
        if (custody.authoritativeStatePresent()) {
            check(custody.exists()) { "The table custody is unavailable" }
        } else {
            createSoftwareTableCustody(custody)
        }
    }

    @Synchronized private fun takePendingSoftwareCustody(): ByteArray? {
        val offered = pendingSoftwareCustody
        pendingSoftwareCustody = null
        return offered
    }

    private fun network() = when (configuration.network) {
        RoundtableBitcoinNetwork.Regtest -> BrowserNetwork.REGTEST
        RoundtableBitcoinNetwork.Signet -> BrowserNetwork.SIGNET
        RoundtableBitcoinNetwork.Mutinynet -> BrowserNetwork.MUTINYNET
        RoundtableBitcoinNetwork.Shrincsnet -> BrowserNetwork.SHRINCSNET
    }
}

/** Prepare a dormant native handle without blocking the coroutine. The original
 * execution is owned by the caller throughout the host drain and native await.
 */
internal suspend fun <T : AutoCloseable> prepareRoundtableNativeResource(effect: ((T) -> T) -> T?): T? {
    class Prepared(val value: T?)
    return awaitRoundtableHostEffect(discard = { prepared: Prepared -> prepared.value?.close() }) {
        var captured: T? = null
        fun capture(resource: T): T {
            if (captured != null) {
                val failure = IllegalStateException("Preparation already owns a native handle")
                if (resource !== captured) try { resource.close() } catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
                throw failure
            }
            captured = resource
            return resource
        }
        try {
            val result = effect(::capture)
            if (captured != null && captured !== result) {
                val failure = IllegalStateException("Preparation returned a different native handle")
                try { result?.close() } catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
                throw failure
            }
            Prepared(result)
        } catch (failure: Throwable) {
            // A lender may throw after its consume callback has already created
            // the job. Retain that handle before the lend's own close can fail.
            try { captured?.close() } catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
            throw failure
        }
    }.value
}

private class NativeReview(val native: BrowserTableReview, val owner: Any) : V3RoundtableReview {
    @Volatile var closed = false
        private set
    override val payment = native.payment().toSessionValue()
    override val detail = native.detail().toSessionValue()
    @Synchronized override fun close() { if (!closed) { closed = true; native.close() } }
}

internal class NativeSession(
    internal val native: BrowserTableSession,
    private val beforeAppDelivery: () -> Unit = {},
) : V3RoundtableSession {
    private val reviewOwner = Any()
    private val channelEntropy = SecureRandom()
    private var closed = false
    private fun freshChannel(): RoundtableAppChannel<NativeReview> {
        val bytes = ByteArray(32).also(channelEntropy::nextBytes)
        val label = bytes.joinToString("") { (it.toInt() and 255).toString(16).padStart(2, '0') }
        return RoundtableAppChannel(label,
            digest = { java.security.MessageDigest.getInstance("SHA-256").digest(it).joinToString("") { byte ->
                (byte.toInt() and 255).toString(16).padStart(2, '0') } },
            reviewIsLive = { it.owner === reviewOwner && !it.closed })
    }
    private var appChannel: RoundtableAppChannel<NativeReview>? = null
    private var lifetimeChannel: RoundtableAppChannel<NativeReview>? = null
    private val lifetimeOwner = Any()
    private enum class AppScope { EXECUTION, LIFETIME }
    private fun channelFor(scope: AppScope) = if (scope == AppScope.LIFETIME) lifetimeChannel else appChannel
    private fun ownerFor(scope: AppScope) = if (scope == AppScope.LIFETIME) lifetimeOwner else admissionOwner
    // Capture before waiting for the lifecycle monitor. A numeric generation
    // can be reused, but a retired admission owner can never be adopted again.
    @Volatile private var admissionOwner = Any()
    private fun retireChannel() {
        appChannel?.retire()
        appChannel = null
        admissionOwner = Any()
    }
    private fun review(value: BrowserTableReview) = NativeReview(value, reviewOwner)
    private class AppCall<J>(val channel: RoundtableAppChannel<NativeReview>,
        val call: RoundtableAppChannel.Call<NativeReview>, val job: J, val caller: kotlin.coroutines.CoroutineContext, val scope: AppScope = AppScope.EXECUTION)
    /** Synchronous capture is serialized with lifecycle revocation. The retained
     * awaiter then owns the original native job through its terminal drain.
     */
    @Synchronized private fun <J> appCall(originalOwner: Any, caller: kotlin.coroutines.CoroutineContext,
        body: (RoundtableAppChannel<NativeReview>) -> RoundtableEnvelopeRequestBody,
        faultReply: Boolean = false, scope: AppScope = AppScope.EXECUTION, construct: (NativeReview?) -> J): AppCall<J> {
        if (closed || originalOwner !== ownerFor(scope))
            throw kotlinx.coroutines.CancellationException("The original command admission owner ended")
        caller.ensureActive()
        val channel = channelFor(scope) ?: freshChannel().also {
            if (scope == AppScope.LIFETIME) lifetimeChannel = it else appChannel = it
        }
        val request = body(channel)
        val lifetimeRequest = request is RoundtableEnvelopeRequestBody.PrivateRead || request is RoundtableEnvelopeRequestBody.Opening || request is RoundtableEnvelopeRequestBody.PublicRead || request is RoundtableEnvelopeRequestBody.ProposalQuery ||
            (request is RoundtableEnvelopeRequestBody.LocalState && request.action.passive())
        check((scope == AppScope.LIFETIME) == lifetimeRequest) {
            "Application request owner kind mismatch"
        }
        val call = channel.admit(channel.issue(request))
        try { return AppCall(channel, call, channel.start(call, construct), caller, scope) }
        catch (failure: Throwable) {
            try {
                // Construction failed: no job exists to drain. Do not turn this
                // into a claim that a protected command was never invoked.
                if (faultReply && failure is Exception) finishAppFailure(AppCall(channel, call, Unit, caller, scope), failure)
                throw failure
            } finally { channel.releaseAfterDrain(call) }
        }
    }
    private fun checkAppDelivery(call: AppCall<*>) {
        beforeAppDelivery()
        call.caller.ensureActive()
        // Losing delivery cannot trigger ordinary-error recovery under a new adoption.
        if (closed || channelFor(call.scope) !== call.channel)
            throw kotlinx.coroutines.CancellationException("The original command delivery owner ended")
    }
    @Synchronized private fun finishAppCall(call: AppCall<*>, body: RoundtableEnvelopeResponseBody): RoundtableEnvelopeResponseBody {
        checkAppDelivery(call)
        return call.channel.accept(call.call, call.channel.response(call.call, body))
    }
    private fun finishAppFailure(call: AppCall<*>, failure: Exception): Nothing {
        // Classification rethrows coroutine cancellation unchanged. Delivery
        // still checks the original caller/channel after the retained job drains.
        val category = roundtableOperationFailure(failure)
        val fault = RoundtableEnvelopeResponseBody.Fault(category)
        val accepted = finishAppCall(call, fault) as RoundtableEnvelopeResponseBody.Fault
        throw RoundtableOperationException(accepted.failure)
    }
    private fun finishAppCall(call: AppCall<*>, value: RoundtableSessionCommandOutcome) =
        (finishAppCall(call, RoundtableEnvelopeResponseBody.Command(value, null)) as RoundtableEnvelopeResponseBody.Command).outcome
    @Synchronized private fun finishPreparation(call: AppCall<*>, operationId: String, original: NativeReview?): NativeReview? {
        checkAppDelivery(call)
        val facts = original?.let { RoundtableReviewFacts(call.channel.reference(it), it.payment, it.detail) }
        call.channel.accept(call.call, call.channel.response(call.call, RoundtableEnvelopeResponseBody.Prepared(operationId, facts)))
        return original // Public facts can never construct or replace this object.
    }
    @Synchronized private fun releaseAppCall(call: AppCall<*>) { call.channel.releaseAfterDrain(call.call) }

    private fun localActionJob(action: BrowserTableLocalAction, now: ULong, request: BrowserExecutionHandle? = null): RoundtableRetainedJob<BrowserTableLocalActionResult> {
        val job = if (request == null) BrowserTableLocalActionJob(native, action, now)
            else BrowserTableLocalActionJob.withRequest(native, action, now, request)
        return object : RoundtableRetainedJob<BrowserTableLocalActionResult> {
            override fun poll() = job.poll()
            override fun cancel() = job.cancel()
            override fun isFinished() = job.isFinished()
            override fun close() = job.close()
        }
    }
    private fun RoundtableLocalStateAction.toNative(): BrowserTableLocalAction = when (this) {
        is RoundtableLocalStateAction.ApproveFormation -> BrowserTableLocalAction.ApproveFormation(candidateId)
        RoundtableLocalStateAction.RejectFormation -> BrowserTableLocalAction.RejectFormation
        RoundtableLocalStateAction.RetryFormation -> BrowserTableLocalAction.RetryFormation
        RoundtableLocalStateAction.ResumeDelivery -> BrowserTableLocalAction.ResumeDelivery
        is RoundtableLocalStateAction.Republish -> BrowserTableLocalAction.Republish(txid)
        is RoundtableLocalStateAction.CheckSavedSignatures -> BrowserTableLocalAction.CheckSavedSignatures(txid)
        is RoundtableLocalStateAction.Hide -> BrowserTableLocalAction.Hide(txid)
        is RoundtableLocalStateAction.Restore -> BrowserTableLocalAction.Restore(txid)
        is RoundtableLocalStateAction.AcknowledgeClosures -> BrowserTableLocalAction.AcknowledgeClosures(highWater)
        RoundtableLocalStateAction.Snapshot -> BrowserTableLocalAction.Snapshot
        RoundtableLocalStateAction.RefreshExecution -> BrowserTableLocalAction.RefreshExecution
        is RoundtableLocalStateAction.StopPaymentWork -> BrowserTableLocalAction.StopPaymentWork(txid)
        is RoundtableLocalStateAction.DiscardPreparation -> BrowserTableLocalAction.DiscardPreparation(txid, incarnation)
    }
    private suspend fun stateOperation(action: RoundtableLocalStateAction, now: ULong, budgetMillis: ULong? = null): RoundtableLocalStateResult {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val scope = if (action.passive()) AppScope.LIFETIME else AppScope.EXECUTION
        val originalOwner = ownerFor(scope)
        // Capture before waiting on admission. The original request budget cannot restart there.
        val request = budgetMillis?.let { BrowserExecutionHandle(it.coerceAtMost(10_000u)) }
        try {
            val captured = appCall(originalOwner, caller, { RoundtableEnvelopeRequestBody.LocalState(action, now, budgetMillis) },
                faultReply = true, scope = scope) { localActionJob(action.toNative(), now, request) }
            try {
                val result = try {
                    when (val nativeValue = awaitRoundtableRetainedJob(captured.job) { }) {
                        is BrowserTableLocalActionResult.Snapshot -> RoundtableLocalStateResult.Snapshot(nativeValue.snapshot.toSessionValue())
                        is BrowserTableLocalActionResult.Repair -> RoundtableLocalStateResult.Repair(nativeValue.status.toSessionValue())
                        else -> error("Local state result kind mismatch")
                    }
                } catch (failure: Exception) { finishAppFailure(captured, failure) }
                return (finishAppCall(captured, RoundtableEnvelopeResponseBody.LocalState(result)) as RoundtableEnvelopeResponseBody.LocalState).result
            } finally { releaseAppCall(captured) }
        } finally { request?.close() }
    }
    private suspend fun publicRead(action: RoundtablePublicRead, budgetMillis: ULong = 10_000u): RoundtablePublicReadResult {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val originalOwner = lifetimeOwner
        // The original ceiling includes time waiting for lifecycle admission.
        BrowserExecutionHandle(budgetMillis.coerceAtMost(10_000u)).use { request ->
            val nativeAction = when (action) {
                RoundtablePublicRead.DESCRIPTORS -> BrowserTableLocalAction.PublicDescriptors
                RoundtablePublicRead.AGREEMENT -> BrowserTableLocalAction.PublicAgreement
                RoundtablePublicRead.DIAGNOSTICS -> BrowserTableLocalAction.InvitationDiagnostics
            }
            val captured = appCall(originalOwner, caller,
                { RoundtableEnvelopeRequestBody.PublicRead(action, 0u, budgetMillis) },
                faultReply = true, scope = AppScope.LIFETIME) { localActionJob(nativeAction, 0u, request) }
            try {
                val result = try {
                    when (val value = awaitRoundtableRetainedJob(captured.job) {}) {
                        is BrowserTableLocalActionResult.PublicDescriptors -> RoundtablePublicReadResult.Descriptors(value.descriptors.toSessionValue())
                        is BrowserTableLocalActionResult.PublicAgreement -> RoundtablePublicReadResult.Agreement(value.bytes)
                        is BrowserTableLocalActionResult.InvitationDiagnostics -> RoundtablePublicReadResult.Diagnostics(value.diagnostics.toApp())
                        else -> error("Public read result kind mismatch")
                    }
                } catch (failure: Exception) { finishAppFailure(captured, failure) }
                return (finishAppCall(captured, RoundtableEnvelopeResponseBody.PublicRead(result)) as RoundtableEnvelopeResponseBody.PublicRead).result
            } finally { releaseAppCall(captured) }
        }
    }
    private suspend fun localRead(action: RoundtableLocalStateAction, now: ULong, budgetMillis: ULong): RoundtableSessionSnapshot =
        (stateOperation(action, now, budgetMillis) as RoundtableLocalStateResult.Snapshot).snapshot
    private suspend fun localSnapshot(action: RoundtableLocalStateAction, now: ULong) =
        (stateOperation(action, now) as RoundtableLocalStateResult.Snapshot).snapshot
    private suspend fun relayOperation(operation: RoundtableRelayOperation, now: ULong,
        context: BrowserTableOperationContext? = null,
        closing: NativeRoundtableClosingDeliveryBudget? = null): RoundtableSessionSnapshot {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val originalOwner = admissionOwner
        val cost = NativeRelayCallerCost.job(operation)
        val captured = cost.create { appCall(originalOwner, caller, { RoundtableEnvelopeRequestBody.Relay(operation, now) }, faultReply = true) {
            val nativeOperation = when (operation) {
                RoundtableRelayOperation.Drive -> BrowserTableRelayOperation.Drive
                RoundtableRelayOperation.ContinueSigning -> BrowserTableRelayOperation.ContinueSigning
                RoundtableRelayOperation.ContinuePublicInbox -> BrowserTableRelayOperation.ContinuePublicInbox
                is RoundtableRelayOperation.Deliver -> BrowserTableRelayOperation.Deliver(operation.budgetMs, operation.electrumEndpoint)
            }
            if (closing == null) BrowserTableRelayJob(native, nativeOperation, now, context)
            else {
                val delivery = operation as RoundtableRelayOperation.Deliver
                BrowserTableRelayJob.closingDelivery(native, delivery.budgetMs, delivery.electrumEndpoint, now, context, closing.native)
            }
        } }
        val job = captured.job
        try {
            val value = try { awaitRoundtableRetainedJob(cost.wrap(object : RoundtableRetainedJob<BrowserTableSnapshot> {
                override fun poll() = job.poll()
                override fun cancel() = job.cancel()
                override fun isFinished() = job.isFinished()
                override fun close() = job.close()
            })) { /* Detached snapshots cannot restore a closed owner. */ }.toSessionValue() } catch (failure: Exception) { finishAppFailure(captured, failure) }
            return (finishAppCall(captured, RoundtableEnvelopeResponseBody.Relay(value)) as RoundtableEnvelopeResponseBody.Relay).snapshot
        } finally { releaseAppCall(captured) }
    }
    private suspend fun walletOperation(endpoint: String, operation: RoundtableWalletOperation,
        context: BrowserTableOperationContext? = null): RoundtableSessionSnapshot {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val originalOwner = admissionOwner
        val captured = appCall(originalOwner, caller, { RoundtableEnvelopeRequestBody.Wallet(endpoint, operation) }, faultReply = true) {
            val nativeOperation = when (operation) {
                RoundtableWalletOperation.Poll -> BrowserTableWalletOperation.Poll
                RoundtableWalletOperation.Refresh -> BrowserTableWalletOperation.Refresh
                RoundtableWalletOperation.Sync -> BrowserTableWalletOperation.Sync
                is RoundtableWalletOperation.Recovery -> BrowserTableWalletOperation.Recovery(operation.stopGap)
                is RoundtableWalletOperation.Chain -> BrowserTableWalletOperation.Chain(operation.currentTimeSeconds)
                is RoundtableWalletOperation.ReviewChain -> BrowserTableWalletOperation.ReviewChain(operation.currentTimeSeconds)
            }
            BrowserTableWalletJob(native, endpoint, nativeOperation, context)
        }
        val job = captured.job
        try {
            val value = try { awaitRoundtableRetainedJob(object : RoundtableRetainedJob<BrowserTableSnapshot> {
                override fun poll() = job.poll()
                override fun cancel() = job.cancel()
                override fun isFinished() = job.isFinished()
                override fun close() = job.close()
            }) { /* Detached snapshots carry no live owner. */ }.toSessionValue() } catch (failure: Exception) { finishAppFailure(captured, failure) }
            return (finishAppCall(captured, RoundtableEnvelopeResponseBody.Wallet(value)) as RoundtableEnvelopeResponseBody.Wallet).snapshot
        } finally { releaseAppCall(captured) }
    }
    override val supportsProjectionBundle = true
    override fun tryProject(selectedTxid: String?, now: ULong) = native.tryProject(null, selectedTxid, BrowserTablePageDirection.BEFORE, 32u, now)?.toSessionValue()
    override suspend fun projectSnapshot(selectedTxid: String?, now: ULong): V3ScreenProjection? {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val originalOwner = admissionOwner
        val captured = try {
            appCall(originalOwner, caller, { RoundtableEnvelopeRequestBody.Screen(selectedTxid, now) }, faultReply = true) {
                localActionJob(BrowserTableLocalAction.ProjectScreen(selectedTxid), now)
            }
        } catch (busy: RoundtableEnvelopeException) {
            if (busy.reason != RoundtableEnvelopeError.CAPACITY) throw busy
            return null // No job was constructed; preserve the existing deferred display.
        } catch (busy: RoundtableOperationException) {
            if (busy.failure.executionStatus != RoundtableExecutionStatus.DEFERRED) throw busy
            return null
        }
        try {
            val screen = try {
                val value = (awaitRoundtableRetainedJob(captured.job) { } as BrowserTableLocalActionResult.ScreenProjection).screen
                val diagnostics = value.diagnostics?.toApp()
                value.projection?.let { RoundtableScreen.Ready(it.toSessionValue(), diagnostics) }
                    ?: RoundtableScreen.Pending(value.snapshot.toSessionValue(), diagnostics)
            } catch (failure: Exception) {
                if (roundtableExecutionStatus(failure) == RoundtableExecutionStatus.DEFERRED) RoundtableScreen.Deferred
                else finishAppFailure(captured, failure)
            }
            return when (val accepted = (finishAppCall(captured, RoundtableEnvelopeResponseBody.Screen(screen)) as RoundtableEnvelopeResponseBody.Screen).screen) {
                RoundtableScreen.Deferred -> null
                is RoundtableScreen.Pending -> V3ScreenProjection(null, accepted.diagnostics, accepted.snapshot)
                is RoundtableScreen.Ready -> V3ScreenProjection(accepted.projection, accepted.diagnostics, accepted.projection.snapshot)
            }
        } finally { releaseAppCall(captured) }
    }
    override suspend fun preparationReview(operationId: String): V3RoundtableReview? {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val originalOwner = admissionOwner
        val captured = appCall(originalOwner, caller, { RoundtableEnvelopeRequestBody.Preparation(operationId) }, faultReply = true) {
            queryJob(operationId, BrowserTableQuery.PREPARATION_REVIEW) { value ->
                check(value is BrowserTableQueryResult.PreparationReview) { "Query reply kind mismatch" }
                RoundtableQueryReply(value.operationId, value.review?.let(::review))
            }
        }
        var original: NativeReview? = null
        try {
            original = try { awaitRoundtableQuery(operationId, captured.job, discard = { it.close() }) }
                catch (failure: Exception) { finishAppFailure(captured, failure) }
            return finishPreparation(captured, operationId, original)
        } catch (failure: Throwable) {
            try { original?.close() } catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
            throw failure
        } finally { releaseAppCall(captured) }
    }
    override suspend fun executeCommand(operationId: String, command: RoundtableSessionCommand, review: V3RoundtableReview?, now: ULong, beforeFirstPoll: suspend () -> Unit): RoundtableSessionCommandOutcome {
        val caller = kotlinx.coroutines.currentCoroutineContext()
        caller.ensureActive()
        val originalOwner = admissionOwner
        val captured = appCall(originalOwner, caller, body = { channel ->
            val label = review?.let {
                val original = it as? NativeReview ?: error("The original native review is required")
                channel.reference(original)
            }
            RoundtableEnvelopeRequestBody.Execute(operationId, command, label)
        }, faultReply = true) { original -> BrowserTableCommandJob(native, operationId, command.toNative(), original?.native, now) }
        val job = captured.job
        try {
            // A correlation-save failure belongs to the host callback, not to
            // the native operation. Preserve that original failure unchanged.
            var hostCallbackCompleted = false
            val result = try {
                awaitRoundtableCommand(operationId, object : RoundtableCommandJob {
                    override fun poll() = job.poll()?.toSessionOutcome()
                    override fun cancel() = job.cancel()
                    override fun isFinished() = job.isFinished()
                    override fun close() = job.close()
                }) { beforeFirstPoll(); hostCallbackCompleted = true }
            } catch (failure: Exception) {
                if (!hostCallbackCompleted) throw failure
                finishAppFailure(captured, failure)
            }
            return finishAppCall(captured, result)
        } finally { releaseAppCall(captured) }
    }
    override suspend fun commandOutcome(operationId: String): RoundtableSessionCommandOutcome {
        val caller = kotlinx.coroutines.currentCoroutineContext()
        caller.ensureActive()
        val originalOwner = admissionOwner
        val captured = appCall(originalOwner, caller, body = { RoundtableEnvelopeRequestBody.Outcome(operationId) }, faultReply = true) {
            queryJob(operationId, BrowserTableQuery.COMMAND_OUTCOME) { value ->
                check(value is BrowserTableQueryResult.CommandOutcome) { "Query reply kind mismatch" }
                val outcome = value.outcome.toSessionOutcome()
                check(outcome.operationId == operationId) { "Command outcome identity mismatch" }
                RoundtableQueryReply(value.operationId, outcome)
            }
        }
        try {
            val value = try { checkNotNull(awaitRoundtableQuery(operationId, captured.job)) { "Command outcome unavailable" } }
                catch (failure: Exception) { finishAppFailure(captured, failure) }
            return finishAppCall(captured, value)
        } finally { releaseAppCall(captured) }
    }
    override suspend fun commandFailure(operationId: String): RoundtableCommandFailure? {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val originalOwner = admissionOwner
        val captured = appCall(originalOwner, caller, { RoundtableEnvelopeRequestBody.Failure(operationId) }, faultReply = true) {
            queryJob(operationId, BrowserTableQuery.COMMAND_FAILURE) { value ->
                check(value is BrowserTableQueryResult.CommandFailure) { "Query reply kind mismatch" }
                RoundtableQueryReply(value.operationId, value.failure?.toSessionFailure())
            }
        }
        try {
            val value = try { awaitRoundtableQuery(operationId, captured.job) }
                catch (failure: Exception) { finishAppFailure(captured, failure) }
            return (finishAppCall(captured, RoundtableEnvelopeResponseBody.Failure(operationId, value)) as RoundtableEnvelopeResponseBody.Failure).failure
        } finally { releaseAppCall(captured) }
    }
    private fun <T : Any> queryJob(
        operationId: String, kind: BrowserTableQuery,
        decode: (BrowserTableQueryResult) -> RoundtableQueryReply<T>,
    ): RoundtableQueryJob<T> {
        val job = BrowserTableQueryJob(native, operationId, kind)
        return object : RoundtableQueryJob<T> {
            override fun poll(): RoundtableQueryReply<T>? {
                val value = job.poll() ?: return null
                try { return decode(value) }
                catch (failure: Throwable) {
                    // A refused/malformed reply must not leak its opaque review.
                    (value as? BrowserTableQueryResult.PreparationReview)?.review?.close()
                    throw failure
                }
            }
            override fun cancel() = job.cancel()
            override fun isFinished() = job.isFinished()
            override fun close() = job.close()
        }
    }
    override suspend fun openProposal(id: String, endpoint: String, now: ULong, budgetMillis: ULong) =
        opening(id, now, budgetMillis, null)
    private suspend fun opening(id: String, now: ULong, budgetMillis: ULong, context: BrowserTableOperationContext?): V3ProposalOpening {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val originalOwner = lifetimeOwner
        // The ceiling includes waiting for lifecycle admission; no new permission
        // or deadline is captured after that wait. Operation context stays native.
        return BrowserExecutionHandle(budgetMillis.coerceAtMost(10_000u)).use { request ->
            val captured = appCall(originalOwner, caller,
                { RoundtableEnvelopeRequestBody.Opening(id, now, budgetMillis) }, faultReply = true, scope = AppScope.LIFETIME) {
                BrowserTableLocalActionJob.openProposal(native, id, now, request, context)
            }
            val job = captured.job
            var original: V3ProposalOpening? = null
            try {
                original = try {
                    awaitRoundtableRetainedJob(object : RoundtableRetainedJob<V3ProposalOpening> {
                        override fun poll(): V3ProposalOpening? {
                            val result = job.poll() ?: return null
                            val opened = (result as? BrowserTableLocalActionResult.OpenedProposal)?.opening
                                ?: error("Proposal opening reply kind mismatch")
                            try {
                                check(opened.txid == id) { "Proposal opening identity mismatch" }
                                val review = opened.review?.let(::review)
                                return V3ProposalOpening(opened.txid, opened.settled, opened.detail?.toSessionValue(), review, opened.needsWalletRefresh)
                            } catch (failure: Throwable) { opened.review?.close(); throw failure }
                        }
                        override fun cancel() = job.cancel()
                        override fun isFinished() = job.isFinished()
                        override fun close() = job.close()
                    }) { it.review?.close() }
                } catch (failure: Exception) { finishAppFailure(captured, failure) }
                finishOpening(captured, checkNotNull(original))
            } catch (failure: Throwable) {
                try { original?.review?.close() } catch (cleanup: Throwable) { failure.addSuppressed(cleanup) }
                throw failure
            } finally { releaseAppCall(captured) }
        }
    }
    @Synchronized private fun finishOpening(call: AppCall<*>, original: V3ProposalOpening): V3ProposalOpening {
        checkAppDelivery(call)
        val facts = original.review?.let {
            val review = it as? NativeReview ?: error("The original native review is required")
            RoundtableReviewFacts(call.channel.reference(review), review.payment, review.detail)
        }
        call.channel.accept(call.call, call.channel.response(call.call, RoundtableEnvelopeResponseBody.Opening(
            RoundtableOpeningFacts(original.txid, original.settled, original.detail, facts, original.needsWalletRefresh))))
        // Execution registers this same native object in its foreground registry.
        // Neither the lifetime-channel label nor decoded facts recreate it.
        return original
    }
    override fun proposalIsSettled(id: String) = native.proposalIsSettled(id)
    override fun withOperation(context: RoundtableOperationContext): V3RoundtableSession = object : V3RoundtableSession by this {
        private val operation = context.native()
        override fun close() = Unit // Borrowed view; the original session retains its lease.
        override fun reviewMotion(id: String, endpoint: String): V3RoundtableReview = review(native.reviewMotionWithContext(id, endpoint, operation))
        override suspend fun openProposal(id: String, endpoint: String, now: ULong, budgetMillis: ULong) =
            opening(id, now, budgetMillis, operation)
        override suspend fun driveRelay(now: ULong) = relayOperation(RoundtableRelayOperation.Drive, now, operation)
        override suspend fun continueSigning(now: ULong) = relayOperation(RoundtableRelayOperation.ContinueSigning, now, operation)
        override suspend fun continuePublicInbox(now: ULong) = relayOperation(RoundtableRelayOperation.ContinuePublicInbox, now, operation)
        override suspend fun deliverOwed(budgetMs: ULong, endpoint: String?, now: ULong) = relayOperation(RoundtableRelayOperation.Deliver(budgetMs, endpoint), now, operation)
        override suspend fun deliverClosing(budget: RoundtableClosingDeliveryBudget, endpoint: String?, now: ULong) = closingDelivery(budget, endpoint, now, operation)
        override suspend fun refreshChain(endpoint: String, now: ULong) = walletOperation(endpoint, RoundtableWalletOperation.Chain(now), operation)
        override suspend fun refreshReviewChain(endpoint: String, now: ULong) = walletOperation(endpoint, RoundtableWalletOperation.ReviewChain(now), operation)
        override suspend fun pollWallet(endpoint: String) = walletOperation(endpoint, RoundtableWalletOperation.Poll, operation)
        override suspend fun refreshWallet(endpoint: String) = walletOperation(endpoint, RoundtableWalletOperation.Refresh, operation)
        override suspend fun syncWallet(endpoint: String) = walletOperation(endpoint, RoundtableWalletOperation.Sync, operation)
        override suspend fun scanRecoveryWallet(endpoint: String, stopGap: UInt) = walletOperation(endpoint, RoundtableWalletOperation.Recovery(stopGap), operation)
        override fun preparePayment(recipient: String, amount: ULong, feeRate: ULong, endpoint: String, now: ULong): V3RoundtableReview =
            review(native.preparePaymentWithContext(recipient, amount, feeRate, endpoint, now, operation))
        override fun prepareRecoveryReplacement(parent: String, recipient: String, amount: ULong, feeRate: ULong, endpoint: String, now: ULong): V3RoundtableReview =
            review(native.prepareRecoveryReplacementWithContext(parent, recipient, amount, feeRate, endpoint, now, operation))
        override fun approveAndSign(review: V3RoundtableReview, endpoint: String, now: ULong) = approveAndSign(review, endpoint, now, null)
        override fun approveAndSign(review: V3RoundtableReview, endpoint: String, now: ULong, acknowledgement: String?) =
            native.approveAndSignWithContext((review as NativeReview).native, endpoint, now, acknowledgement, operation).toSessionValue()
    }

    private var executionGeneration: Long? = null
    private var visibleExecutionGeneration: Long? = null
    @Synchronized override fun activateExecution(generation: Long) {
        check(!closed) { "The original wallet session is closed" }
        if (executionGeneration == generation) return
        // Retire delivery even if adopting the replacement native owner fails.
        retireChannel()
        BrowserExecutionHandle(null).use { execution ->
            BrowserExecutionHandle(null).use { application -> native.setExecution(execution, application) }
        }
        executionGeneration = generation
    }
    @Synchronized override fun activateVisibleExecution(generation: Long) {
        if (visibleExecutionGeneration == generation) return
        BrowserExecutionHandle(null).use { native.setVisibleExecution(it) }
        visibleExecutionGeneration = generation
    }
    @Synchronized override fun revokeVisibleExecution() {
        native.revokeVisibleExecution()
        visibleExecutionGeneration = null
    }
    @Synchronized override fun revokeExecution() {
        retireChannel()
        revokeVisibleExecution()
        native.revokeExecution()
        executionGeneration = null
    }
    override fun walletFreshness() = native.walletFreshness().toSessionValue()
    override fun snapshot() = native.snapshot().toSessionValue()
    override suspend fun commandSnapshot(budgetMillis: ULong) = localRead(RoundtableLocalStateAction.Snapshot, 0u, budgetMillis)
    override suspend fun refreshExecution(now: ULong, budgetMillis: ULong) = localRead(RoundtableLocalStateAction.RefreshExecution, now, budgetMillis)
    override suspend fun retryFormation(now: ULong) = localSnapshot(RoundtableLocalStateAction.RetryFormation, now)
    override suspend fun approveFormation(candidateId: String, now: ULong) = localSnapshot(RoundtableLocalStateAction.ApproveFormation(candidateId), now)
    override suspend fun rejectFormation(now: ULong) = localSnapshot(RoundtableLocalStateAction.RejectFormation, now)
    override fun invitationDiagnostics() = native.tryInvitationDiagnostics().toApp()
    override suspend fun commandInvitationDiagnostics(budgetMillis: ULong): V3InvitationDiagnostics =
        (publicRead(RoundtablePublicRead.DIAGNOSTICS, budgetMillis) as RoundtablePublicReadResult.Diagnostics).diagnostics
    override suspend fun resumeDelivery(now: ULong) = localSnapshot(RoundtableLocalStateAction.ResumeDelivery, now)
    override suspend fun deliverOwed(budgetMs: ULong, endpoint: String?, now: ULong) = relayOperation(RoundtableRelayOperation.Deliver(budgetMs, endpoint), now)
    override suspend fun deliverClosing(budget: RoundtableClosingDeliveryBudget, endpoint: String?, now: ULong) = closingDelivery(budget, endpoint, now)
    private suspend fun closingDelivery(budget: RoundtableClosingDeliveryBudget, endpoint: String?, now: ULong,
        context: BrowserTableOperationContext? = null): RoundtableSessionSnapshot {
        val original = budget as? NativeRoundtableClosingDeliveryBudget
            ?: error("The original native closing budget is unavailable")
        return relayOperation(RoundtableRelayOperation.Deliver(original.allocationMillis.toULong(), endpoint), now, context, original)
    }
    override suspend fun driveRelay(now: ULong) = relayOperation(RoundtableRelayOperation.Drive, now)
    override suspend fun continueSigning(now: ULong) = relayOperation(RoundtableRelayOperation.ContinueSigning, now)
    override suspend fun continuePublicInbox(now: ULong) = relayOperation(RoundtableRelayOperation.ContinuePublicInbox, now)
    override suspend fun checkSavedSignatures(id: String, now: ULong) = (stateOperation(RoundtableLocalStateAction.CheckSavedSignatures(id), now) as RoundtableLocalStateResult.Repair).status
    override suspend fun republishMotion(id: String, now: ULong) = localSnapshot(RoundtableLocalStateAction.Republish(id), now)
    override suspend fun refreshChain(endpoint: String, now: ULong) = walletOperation(endpoint, RoundtableWalletOperation.Chain(now))
    override suspend fun refreshReviewChain(endpoint: String, now: ULong) = walletOperation(endpoint, RoundtableWalletOperation.ReviewChain(now))
    override suspend fun syncWallet(endpoint: String) = walletOperation(endpoint, RoundtableWalletOperation.Sync)
    override suspend fun scanRecoveryWallet(endpoint: String, stopGap: UInt) = walletOperation(endpoint, RoundtableWalletOperation.Recovery(stopGap))
    override suspend fun pollWallet(endpoint: String) = walletOperation(endpoint, RoundtableWalletOperation.Poll)
    override suspend fun refreshWallet(endpoint: String) = walletOperation(endpoint, RoundtableWalletOperation.Refresh)
    /** Only a live captured file, never a wire label, can construct this job. */
    @Synchronized private fun archiveCall(originalOwner: Any, caller: kotlin.coroutines.CoroutineContext,
        originalFile: RoundtableOwnedDescriptor, action: RoundtableArchiveAction, now: ULong,
        request: BrowserExecutionHandle): AppCall<BrowserTableArchiveJob> {
        if (closed || originalOwner !== admissionOwner)
            throw kotlinx.coroutines.CancellationException("The original archive admission owner ended")
        caller.ensureActive()
        val channel = appChannel ?: freshChannel().also { appChannel = it }
        val access = if (action == RoundtableArchiveAction.VerifyRecovery || action == RoundtableArchiveAction.MatchRecovery) RoundtableArchiveAccess.READ else RoundtableArchiveAccess.WRITE
        val file = channel.file(originalFile, access) { runCatching { originalFile.descriptor }.isSuccess }
        var call: RoundtableAppChannel.Call<NativeReview>? = null
        var constructing = false
        try {
            val admitted = channel.admit(channel.issue(RoundtableEnvelopeRequestBody.Archive(file.reference, action, now)))
            call = admitted
            val job = channel.startFile(admitted, file) { captured ->
                constructing = true
                val nativeAction = when (action) {
                    is RoundtableArchiveAction.WriteInvitation -> BrowserTableArchiveAction.WriteInvitation(action.seat)
                    RoundtableArchiveAction.ExportRecovery -> BrowserTableArchiveAction.ExportRecovery
                    RoundtableArchiveAction.MatchRecovery -> BrowserTableArchiveAction.MatchRecovery
                    RoundtableArchiveAction.VerifyRecovery -> BrowserTableArchiveAction.VerifyRecovery
                    is RoundtableArchiveAction.ExportWatchOnly -> BrowserTableArchiveAction.ExportWatchOnly(action.acknowledgedWarning)
                }
                BrowserTableArchiveJob(native, nativeAction, captured.descriptor, now, request)
            }
            return AppCall(channel, admitted, job, caller)
        } catch (failure: Throwable) {
            try {
                if (constructing && failure is Exception) {
                    finishAppFailure(AppCall(channel, checkNotNull(call), Unit, caller), failure)
                }
                throw failure
            } finally {
                call?.let(channel::releaseAfterDrain)
                channel.forgetFile(file)
            }
        }
    }
    private suspend fun archiveOperation(action: RoundtableArchiveAction, descriptor: Int, now: ULong): RoundtableArchiveResult {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val originalOwner = admissionOwner
        return BrowserExecutionHandle(10_000u).use { request ->
            // Pin the original file before waiting for lifecycle admission.
            // The lender remains exclusive through the original job's drain.
            capturePlatformDescriptor(descriptor).use { originalFile ->
                val call = archiveCall(originalOwner, caller, originalFile, action, now, request)
                val job = call.job
                try {
                    val result = try {
                        awaitRoundtableRetainedJob(object : RoundtableRetainedJob<BrowserTableArchiveResult> {
                            override fun poll() = job.poll()
                            override fun cancel() = job.cancel()
                            override fun isFinished() = job.isFinished()
                            override fun close() = job.close()
                        }) { /* Completed writes remain saved even when delivery is canceled. */ }
                    } catch (failure: Exception) { finishAppFailure(call, failure) }
                    val facts = when (result) {
                        is BrowserTableArchiveResult.Saved -> RoundtableArchiveResult.Saved
                        is BrowserTableArchiveResult.Matched -> RoundtableArchiveResult.Matched(result.sha256)
                        is BrowserTableArchiveResult.Verified -> RoundtableArchiveResult.Verified(result.snapshot.toSessionValue())
                    }
                    val file = (call.call.request.body as RoundtableEnvelopeRequestBody.Archive).file
                    (finishAppCall(call, RoundtableEnvelopeResponseBody.Archive(file, facts)) as RoundtableEnvelopeResponseBody.Archive).result
                } finally { releaseAppCall(call) }
            }
        }
    }
    override suspend fun writeInvitation(slot: UByte, descriptor: Int) {
        check(archiveOperation(RoundtableArchiveAction.WriteInvitation(slot), descriptor, 0u) is RoundtableArchiveResult.Saved)
    }
    override suspend fun exportWatchOnly(fileDescriptor: Int, now: ULong) {
        check(archiveOperation(RoundtableArchiveAction.ExportWatchOnly(acknowledgedWarning = true), fileDescriptor, now) is RoundtableArchiveResult.Saved)
    }
    override suspend fun exportRecovery(fileDescriptor: Int, now: ULong) {
        check(archiveOperation(RoundtableArchiveAction.ExportRecovery, fileDescriptor, now) is RoundtableArchiveResult.Saved)
    }
    override suspend fun matchRecovery(fileDescriptor: Int, now: ULong): String =
        (archiveOperation(RoundtableArchiveAction.MatchRecovery, fileDescriptor, now) as RoundtableArchiveResult.Matched).sha256

    override suspend fun verifyRecovery(fileDescriptor: Int, now: ULong): RoundtableSessionSnapshot =
        (archiveOperation(RoundtableArchiveAction.VerifyRecovery, fileDescriptor, now) as RoundtableArchiveResult.Verified).snapshot
    override suspend fun softwareCustodyWords(): List<String> {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val originalOwner = lifetimeOwner
        // The native request starts before waiting for lifecycle admission. Words
        // stay in the original native result; no public message can carry them.
        return BrowserExecutionHandle(10_000u).use { request ->
            val call = appCall(originalOwner, caller,
                { RoundtableEnvelopeRequestBody.PrivateRead(0u, 10_000u) },
                faultReply = true, scope = AppScope.LIFETIME) {
                localActionJob(BrowserTableLocalAction.SoftwareCustodyWords, 0u, request)
            }
            try {
                val words = try {
                    (awaitRoundtableRetainedJob(call.job) {} as BrowserTableLocalActionResult.SoftwareCustodyWords).words
                } catch (failure: Exception) { finishAppFailure(call, failure) }
                finishPrivateWords(call, words)
            } finally { releaseAppCall(call) }
        }
    }
    @Synchronized private fun finishPrivateWords(call: AppCall<*>, words: List<String>): List<String> {
        checkAppDelivery(call)
        call.channel.accept(call.call, call.channel.response(call.call, RoundtableEnvelopeResponseBody.PrivateReady))
        // Return only this completed job's original value. The marker cannot
        // look up, reconstruct or re-read it. JVM strings remain non-zeroizable.
        return words
    }
    override suspend fun publicDescriptors(): RoundtableSessionPublicDescriptors =
        (publicRead(RoundtablePublicRead.DESCRIPTORS) as RoundtablePublicReadResult.Descriptors).descriptors
    override fun preparePayment(recipient: String, amount: ULong, feeRate: ULong, endpoint: String, now: ULong): V3RoundtableReview =
        review(native.preparePayment(recipient, amount, feeRate, endpoint, now))
    override fun prepareRecoveryReplacement(parent: String, recipient: String, amount: ULong, feeRate: ULong, endpoint: String, now: ULong): V3RoundtableReview = review(native.prepareRecoveryReplacement(parent, recipient, amount, feeRate, endpoint, now))
    override fun reviewMotion(id: String, endpoint: String): V3RoundtableReview = review(native.reviewMotion(id, endpoint))
    override fun approveAndSign(review: V3RoundtableReview, endpoint: String, now: ULong) =
        native.approveAndSign((review as NativeReview).native, endpoint, now, null).toSessionValue()
    override fun approveAndSign(review: V3RoundtableReview, endpoint: String, now: ULong, acknowledgement: String?) =
        native.approveAndSign((review as NativeReview).native, endpoint, now, acknowledgement).toSessionValue()
    private suspend fun queryProposals(query: RoundtableProposalQuery, now: ULong): RoundtableProposalQueryResult {
        val caller = kotlinx.coroutines.currentCoroutineContext(); caller.ensureActive()
        val captured = appCall(lifetimeOwner, caller, { RoundtableEnvelopeRequestBody.ProposalQuery(query, now) },
            faultReply = true, scope = AppScope.LIFETIME) {
            val nativeQuery = when (query) {
                is RoundtableProposalQuery.Page -> BrowserTableProposalQuery.Page(query.cursor, query.limit)
                is RoundtableProposalQuery.Window -> BrowserTableProposalQuery.Window(query.anchor, query.direction.toNative(), query.limit)
                is RoundtableProposalQuery.DismissedWindow -> BrowserTableProposalQuery.DismissedWindow(query.anchor, query.direction.toNative(), query.limit)
                is RoundtableProposalQuery.Detail -> BrowserTableProposalQuery.Detail(query.txid)
                is RoundtableProposalQuery.Overlaps -> BrowserTableProposalQuery.Overlaps(query.txid, query.cursor, query.limit)
            }
            localActionJob(BrowserTableLocalAction.QueryProposals(nativeQuery), now)
        }
        try {
            val value = try {
                val nativeValue = (awaitRoundtableRetainedJob(captured.job) { } as BrowserTableLocalActionResult.ProposalQuery).result
                when (nativeValue) {
                    is BrowserTableProposalQueryResult.Page -> RoundtableProposalQueryResult.Page(nativeValue.page.toSessionValue())
                    is BrowserTableProposalQueryResult.Window -> RoundtableProposalQueryResult.Window(nativeValue.window.toSessionValue())
                    is BrowserTableProposalQueryResult.Detail -> RoundtableProposalQueryResult.Detail(nativeValue.detail.toSessionValue())
                }
            } catch (failure: Exception) { finishAppFailure(captured, failure) }
            return (finishAppCall(captured, RoundtableEnvelopeResponseBody.ProposalQuery(value)) as RoundtableEnvelopeResponseBody.ProposalQuery).result
        } finally { releaseAppCall(captured) }
    }
    override suspend fun commandProposalPage(cursor: String?, limit: UInt, now: ULong) =
        (queryProposals(RoundtableProposalQuery.Page(cursor, limit), now) as RoundtableProposalQueryResult.Page).page
    override suspend fun commandProposalWindow(anchor: String?, direction: RoundtableSessionPageDirection, limit: UInt, now: ULong) =
        (queryProposals(RoundtableProposalQuery.Window(anchor, direction, limit), now) as RoundtableProposalQueryResult.Window).window
    override suspend fun commandDismissedProposalWindow(anchor: String?, direction: RoundtableSessionPageDirection, limit: UInt, now: ULong) =
        (queryProposals(RoundtableProposalQuery.DismissedWindow(anchor, direction, limit), now) as RoundtableProposalQueryResult.Window).window
    override suspend fun commandProposalDetail(id: String, now: ULong) =
        (queryProposals(RoundtableProposalQuery.Detail(id), now) as RoundtableProposalQueryResult.Detail).detail
    override suspend fun commandProposalOverlaps(id: String, cursor: String?, limit: UInt, now: ULong) =
        (queryProposals(RoundtableProposalQuery.Overlaps(id, cursor, limit), now) as RoundtableProposalQueryResult.Page).page
    override fun proposalOverview(now: ULong) = native.proposalOverview(now).toSessionValue()
    override fun proposalPage(cursor: String?, limit: UInt, now: ULong) = native.proposalPage(cursor, limit, now).toSessionValue()
    override fun proposalWindow(anchor: String?, direction: RoundtableSessionPageDirection, limit: UInt, now: ULong) = native.proposalWindow(anchor, direction.toNative(), limit, now).toSessionValue()
    override fun dismissedProposalWindow(anchor: String?, direction: RoundtableSessionPageDirection, limit: UInt, now: ULong) = native.dismissedProposalWindow(anchor, direction.toNative(), limit, now).toSessionValue()
    override suspend fun hideProposal(id: String, now: ULong) = localSnapshot(RoundtableLocalStateAction.Hide(id), now)
    override suspend fun restoreProposal(id: String, now: ULong) = localSnapshot(RoundtableLocalStateAction.Restore(id), now)
    override fun proposalDetail(id: String, now: ULong) = native.proposalDetail(id, now).toSessionValue()
    override fun proposalOverlaps(id: String, cursor: String?, limit: UInt, now: ULong) = native.proposalOverlaps(id, cursor, limit, now).toSessionValue()
    override fun declineMotion(review: V3RoundtableReview, operationId: String, now: ULong) = native.declineMotion((review as NativeReview).native, operationId, now).toSessionValue()
    override fun resumeMotion(review: V3RoundtableReview, acknowledgement: String?, operationId: String, endpoint: String, now: ULong) =
        native.resumeMotion((review as NativeReview).native, acknowledgement, operationId, endpoint, now).toSessionValue()
    override suspend fun discardPreparation(id: String, incarnation: ULong, now: ULong) =
        localSnapshot(RoundtableLocalStateAction.DiscardPreparation(id, incarnation), now)
    override suspend fun stopPaymentWork(id: String, now: ULong) = localSnapshot(RoundtableLocalStateAction.StopPaymentWork(id), now)
    override suspend fun acknowledgeProposalClosures(highWater: ULong, now: ULong) = localSnapshot(RoundtableLocalStateAction.AcknowledgeClosures(highWater), now)
    @Synchronized override fun close() {
        if (closed) return
        closed = true
        try { revokeExecution() } finally { appChannel?.retire(); lifetimeChannel?.retire(); native.close() }
    }
}

internal fun nativeSoftwareCustodyMint(): RoundtableSoftwareCustodyMint {
    val minted = browserTableMintSoftwareCustody()
    return RoundtableSoftwareCustodyMint(minted.blob, minted.words)
}

internal fun nativeSoftwareCustodyFromWords(words: List<String>): ByteArray =
    browserTableSoftwareCustodyFromWords(words)

/**
 * Polls [read] while native returns DEFERRED for a busy table, local store opening, or retained recovery job,
 * for at most [boundMillis]. Any other failure, and a refusal past the bound, is returned as is.
 */
internal fun <T> awaitingTableTurn(
    boundMillis: Long = 10_000,
    pause: (Long) -> Unit = { Thread.sleep(it) },
    clock: () -> Long = System::nanoTime,
    read: () -> T,
): T {
    val deadline = clock() + boundMillis * 1_000_000
    while (true) {
        try {
            return read()
        } catch (busy: BrowserException.Execution) {
            if (busy.status != BrowserExecutionStatus.DEFERRED || clock() >= deadline) throw busy
        }
        pause(20)
    }
}

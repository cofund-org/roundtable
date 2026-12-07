/*
 * Copyright 2026 Bitcoin MDK contributors.
 * Licensed under the Apache License, Version 2.0.
 */
package org.roundtable

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.collect
import kotlinx.coroutines.launch

/** Android boundary for starting and stopping the one process-local active-ceremony service. */
internal interface RoundtableActiveCeremonyServiceController {
    /** Throws when Android does not accept the explicit service start request. */
    fun start()

    fun stop()
}

/**
 * Owns the repository's process-level drive lease.
 *
 * The Activity and foreground service never call [RoundtableRepository.onForeground] directly.
 * They report their lifecycle here, and this coordinator translates both owners into exactly one
 * repository generation. A pending foreground-service start counts as an owner so an Activity
 * stop cannot create a gap before [RoundtableActiveCeremonyService.onStartCommand] promotes it.
 */
internal class RoundtableActiveCeremonyCoordinator(
    private val snapshots: StateFlow<RoundtableSnapshot>,
    private val repositoryForeground: () -> Unit,
    private val repositoryBackground: () -> Unit,
    private val serviceController: RoundtableActiveCeremonyServiceController?,
    private val scope: CoroutineScope,
    private val runtimeState: StateFlow<RoundtableRuntimeState> = MutableStateFlow(RoundtableRuntimeState.RUNNING),
    private val repositoryUiVisibility: (Boolean) -> Unit = {},
    private val currentTimeSeconds: () -> Long = { hostEpochMillis() / 1000 },
) {
    private val lock = Any()
    // State reconciliation and its external side effects form one ordered transition. Without
    // this gate, a concurrent Activity stop could execute repositoryBackground before an older
    // Activity start executes repositoryForeground, leaving the process driver running with no
    // owner even though the protected state itself was updated under [lock]. JVM monitors are
    // reentrant, which also lets a denied service start reconcile its rollback synchronously.
    private val transitionGate = Any()

    private var observation: Job? = null
    private var uiForeground = false
    private var systemSuspended = false
    private var activeCeremony = canRun(snapshots.value)
    private var repositoryDriving = false
    private var serviceRequested = false
    private var serviceAttached = false
    private var serviceStopRequested = false
    private var serviceLaunchSuppressed = false
    private var automaticCommandCount = 0

    fun start() {
        synchronized(lock) {
            if (observation != null) return
            observation = scope.launch {
                combine(snapshots, runtimeState) { snapshot, _ -> snapshot }.collect(::onSnapshot)
            }
        }
    }

    fun onSystemSleeping() { transition { systemSuspended = true } }
    fun onSystemAwake() { transition { systemSuspended = false } }

    fun onUiForeground() {
        transition {
            uiForeground = true
            activeCeremony = canRun(snapshots.value)
            // A new user-visible lifecycle is fresh authority to try again after Android denied,
            // destroyed, or timed out a previous foreground service.
            serviceLaunchSuppressed = false
        }
    }

    fun onUiBackground() {
        transition {
            // Read the current value synchronously so an Activity stop cannot race the collector
            // and revoke the drive lease after an active snapshot was already published.
            activeCeremony = canRun(snapshots.value)
            uiForeground = false
        }
    }

    /** Called only after this start delivery has fulfilled Android's foreground promotion. */
    fun onServiceStarted() {
        transition {
            serviceAttached = true
        }
    }

    /**
     * Acquires service ownership before a visible user command can enter automatic native work.
     * This closes the approval/onStop race where the old snapshot still reflects a human wait.
     */
    fun onAutomaticCommandStarted() {
        transition {
            automaticCommandCount += 1
        }
    }

    fun onAutomaticCommandFinished() {
        transition {
            check(automaticCommandCount > 0) { "RoundTable automatic command lease underflow" }
            automaticCommandCount -= 1
            activeCeremony = canRun(snapshots.value)
        }
    }

    /** Rechecks the latest projection so an idle service can stop without a restart race. */
    fun onServiceObservedIdle(): Boolean = transition {
        activeCeremony = canRun(snapshots.value)
        serviceAttached && !serviceNeededLocked()
    }

    fun onServiceDestroyed() {
        transition {
            val unexpectedlyLost = serviceRequested && serviceNeededLocked()
            serviceAttached = false
            serviceRequested = false
            serviceStopRequested = false
            // Android does not permit a background restart from onDestroy. Keep the protected
            // session paused until a new visible Activity supplies legal start authority.
            if (unexpectedlyLost && !uiForeground) serviceLaunchSuppressed = true
        }
    }

    /** Called before the service obeys Android's foreground-service timeout and stops itself. */
    fun onServiceTimedOut() {
        transition {
            serviceRequested = false
            serviceStopRequested = true
            serviceLaunchSuppressed = true
        }
    }

    private fun onSnapshot(snapshot: RoundtableSnapshot) {
        transition {
            val wasActive = activeCeremony
            activeCeremony = canRun(snapshot)
            if (wasActive && !activeCeremony) {
                // A later user command may enter a new active phase and request a fresh service.
                serviceLaunchSuppressed = false
            }
        }
    }

    private fun <T> transition(update: () -> T): T = synchronized(transitionGate) {
        val (result, actions) = synchronized(lock) {
            update() to reconcileLocked()
        }
        execute(actions)
        result
    }

    private fun reconcileLocked(): Actions {
        var startService = false
        var stopService = false

        val serviceNeeded = serviceNeededLocked()
        val mayStartService =
            serviceController != null && serviceNeeded && uiForeground && !serviceLaunchSuppressed && !serviceStopRequested
        if (mayStartService && !serviceRequested && !serviceAttached) {
            serviceRequested = true
            startService = true
        }

        // Android can crash the process when an accepted startForegroundService
        // is stopped before it calls startForeground. Work may drain before the
        // service's start delivery; retain that pending owner until it promotes
        // and calls onServiceStarted, then reconcile the idle stop normally.
        if (!serviceNeeded && serviceAttached && !serviceStopRequested) {
            serviceRequested = false
            serviceStopRequested = true
            stopService = true
        }

        // A requested (including not-yet-attached) service bridges Activity.onStop to
        // Service.onStartCommand promotion. An attached service whose request was revoked is stopping.
        val shouldDrive = !systemSuspended && (uiForeground || serviceRequested)
        val startRepository = shouldDrive && !repositoryDriving
        val stopRepository = !shouldDrive && repositoryDriving
        repositoryDriving = shouldDrive

        return Actions(
            uiVisible = uiForeground && !systemSuspended,
            startRepository = startRepository,
            stopRepository = stopRepository,
            startService = startService,
            stopService = stopService,
        )
    }

    private fun serviceNeededLocked(): Boolean = activeCeremony || automaticCommandCount > 0

    private fun canRun(snapshot: RoundtableSnapshot): Boolean {
        if (!snapshot.requiresActiveCeremonyService() || runtimeState.value == RoundtableRuntimeState.PAUSED) return false
        // A paused repository may still expose its last projection. Do not launch a service
        // from that expired projection before the native local-only refresh gets a turn.
        val deadline = snapshot.pendingWork.execution?.serviceDeadlineUnix
        return deadline == null || deadline > currentTimeSeconds()
    }

    private fun execute(actions: Actions) {
        repositoryUiVisibility(actions.uiVisible)
        if (actions.startRepository) repositoryForeground()
        if (actions.startService) {
            val accepted = try {
                serviceController?.start()
                true
            } catch (_: RuntimeException) {
                false
            }
            if (!accepted) {
                transition {
                    serviceRequested = false
                    serviceLaunchSuppressed = true
                }
            }
        }
        if (actions.stopService) serviceController?.stop()
        if (actions.stopRepository) repositoryBackground()
    }

    private data class Actions(
        val uiVisible: Boolean,
        val startRepository: Boolean,
        val stopRepository: Boolean,
        val startService: Boolean,
        val stopService: Boolean,
    )
}

/**
 * Continuous Android execution is reserved for protocol work which can advance without a person.
 * Review-required Motions stop at the human boundary; a user's approval enters a driver phase and
 * starts the service again. Current formation supplies native, persisted sending eligibility;
 * waiting for participants and passive repair never grant a service lease. The older desktop
 * protocol retains its explicit legacy work adapter in RoundtablePendingWork.
 */
internal fun RoundtableSnapshot.requiresActiveCeremonyService(): Boolean = pendingWork.requiresExecution

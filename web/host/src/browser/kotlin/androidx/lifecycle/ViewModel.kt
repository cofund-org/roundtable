/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package androidx.lifecycle

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel

/**
 * The view model's base, under Android's name. The browser's host runs in a worker with no
 * Android or Compose lifecycle: the worker owns the view model and clears it when it ends.
 */
abstract class ViewModel {
    // As on Android: work started from the owning thread runs at once, until it first suspends.
    internal val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    protected open fun onCleared() = Unit
    fun clear() { scope.cancel(); onCleared() }
}

val ViewModel.viewModelScope: CoroutineScope get() = scope

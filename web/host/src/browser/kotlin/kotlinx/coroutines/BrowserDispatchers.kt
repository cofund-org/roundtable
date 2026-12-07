/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package kotlinx.coroutines

/**
 * The shared host moves blocking file and engine work to `Dispatchers.IO`, which the browser
 * build of the coroutines library does not have. The worker has one thread, so that work runs
 * on its default dispatcher.
 */
val Dispatchers.IO: CoroutineDispatcher get() = Dispatchers.Default

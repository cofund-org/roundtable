/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.util.concurrent.atomic

// The shared host is written against a few JVM classes. The browser has one thread, its worker,
// so these are plain values with the JVM classes' names and the members the shared code uses
// (apps/roundtable-host/README.md).

class AtomicLong(private var value: Long = 0) {
    fun get(): Long = value
    fun set(newValue: Long) { value = newValue }
    fun incrementAndGet(): Long = ++value
    fun getAndIncrement(): Long = value++
    fun decrementAndGet(): Long = --value
    fun addAndGet(delta: Long): Long { value += delta; return value }
    fun getAndAdd(delta: Long): Long = value.also { value += delta }
    fun getAndSet(newValue: Long): Long = value.also { value = newValue }
    fun compareAndSet(expected: Long, newValue: Long): Boolean = (value == expected).also { if (it) value = newValue }
    fun updateAndGet(update: (Long) -> Long): Long { value = update(value); return value }
    override fun toString() = value.toString()
}

class AtomicInteger(private var value: Int = 0) {
    fun get(): Int = value
    fun set(newValue: Int) { value = newValue }
    fun incrementAndGet(): Int = ++value
    fun getAndIncrement(): Int = value++
    fun decrementAndGet(): Int = --value
    fun addAndGet(delta: Int): Int { value += delta; return value }
    fun getAndSet(newValue: Int): Int = value.also { value = newValue }
    fun compareAndSet(expected: Int, newValue: Int): Boolean = (value == expected).also { if (it) value = newValue }
    override fun toString() = value.toString()
}

class AtomicBoolean(private var value: Boolean = false) {
    fun get(): Boolean = value
    fun set(newValue: Boolean) { value = newValue }
    fun getAndSet(newValue: Boolean): Boolean = value.also { value = newValue }
    fun compareAndSet(expected: Boolean, newValue: Boolean): Boolean = (value == expected).also { if (it) value = newValue }
    override fun toString() = value.toString()
}

class AtomicReference<T>(private var value: T) {
    fun get(): T = value
    fun set(newValue: T) { value = newValue }
    fun getAndSet(newValue: T): T = value.also { value = newValue }
    /** By identity, as on the JVM. */
    fun compareAndSet(expected: T, newValue: T): Boolean = (value === expected).also { if (it) value = newValue }
    override fun toString() = value.toString()
}

/*
 * RoundTable mark — VERBATIM PORT of apps/roundtable-android/design/mark-generator.reference.js
 * (the `asciiLogo(frame, opt)` function; the same function lives in design/RoundTable Wallet.dc.html).
 *
 * This file is a line-by-line translation of that JavaScript and is pinned by golden fixtures under
 * app/src/test/resources/roundtable-mark/ that were produced by running the JavaScript itself.
 * Do NOT "improve", tidy, or refactor the arithmetic here: every Math.floor, every `%`, every
 * integer-vs-double division and every evaluation order is deliberately kept identical to the JS
 * so that the Android mark is pixel-for-pixel (character-for-character) the design's mark.
 * If the reference changes, port the change and regenerate the fixtures.
 *
 * JS semantics that needed explicit handling (each is marked `// JS:` inline):
 *  - JS `%` keeps the sign of the dividend. Kotlin `%` on Int/Long/Double does the same, so `jsRem`
 *    is a named identity; it exists to make the intent visible wherever the JS operand could be
 *    negative. The `((x % LOOP) + LOOP) % LOOP` idiom of the multi-table branch is kept in `posMod`.
 *  - `Math.floor(a / b)` on two integers is `Math.floorDiv` (exact for any int magnitude).
 *  - `x ** 2` is `x * x` (V8 lowers a constant exponent of 2 to a multiply; fdlibm pow does too).
 *  - JS numbers are doubles: positions, radii and sizes stay Double; loop counters stay Int; the
 *    stream cursors `k` / `liveOff` / `counters` are Long because they are frame-scaled products.
 *  - Truthiness: `o.seatN || 6`, `o.cols || 70`, `o.rows || 52`, `o.S || 22`, `o.stream || 1.7`,
 *    `o.streamDiv ? … : …` and `T.kS || 1` all treat 0 (and null/undefined) as "absent". For the
 *    double-valued ones NaN is falsy too (`jsTruthy`). Negative values are truthy and kept: a
 *    negative `cols` yields `rows` empty strings, a negative `rows` yields no rows, and a negative
 *    `seatN` yields a relay-only table — exactly as the JS does.
 *  - `o.seating[i-1]` / `o.signed[i-1]` past the end of the array is `undefined` (falsy): `getOrNull`.
 *  - Fields the JS leaves `undefined` on a table (`kS`, `relayLive`, `flash`, `waveAt`) are nullable
 *    here; each read site applies the same coercion the JS expression did.
 *  - `str[i]` with a negative `i` is `undefined` in JS, and `row += undefined` appends the nine
 *    characters "undefined". That happens whenever a stream cursor goes negative (negative `frame`,
 *    `stream` or `streamDiv`); `jsCharAt` returns the sentinel `UNDEFINED` and `appendJs` expands it
 *    to "undefined", so those garbage frames are reproduced rather than thrown on. (`-0 % n` is
 *    `-0`, whose property key is "0", so an exact multiple of the length still reads `str[0]`;
 *    Kotlin's `%` gives `0` there, which agrees.)
 *  - `Math.sin` / `Math.cos` in V8 and Kotlin's `StrictMath` are both fdlibm-derived but not the
 *    same kernels: over the generator's own angles they agree bit-for-bit in all but ~0.5% of
 *    cases and differ by exactly 1 ulp there (a ~1e-16 relative perturbation of a seat centre).
 *    The golden fixtures pass because no rendered cell sits within ~1e-8 of a disc boundary;
 *    `StrictMath` is used because it is deterministic across JVMs and devices (`Math` is an
 *    intrinsic that differs from V8 an order of magnitude more often).
 */
package org.roundtable.ui.mark

import org.roundtable.ui.platform.markCos
import org.roundtable.ui.platform.markSin
import kotlin.math.abs
import kotlin.math.max
import kotlin.math.min
import kotlin.math.sqrt

/**
 * Mirrors the JS `opt` object. `null` means the JS key was absent.
 * `scale` is the JS `S`. `stream` null (or 0.0) means the JS default 1.7.
 */
data class RoundtableMarkOptions(
    val seatN: Int? = null,
    val cols: Int = 70,
    val rows: Int = 52,
    val scale: Double = 22.0,
    val stream: Double? = null,
    val streamDiv: Int? = null,
    val seating: List<Boolean>? = null,
    val signed: List<Boolean>? = null,
    val sigDone: Boolean = false,
    val calm: Boolean = false,
)

/**
 * One rendered frame. Each list has `rows` strings of exactly `cols` characters, to be drawn in a
 * monospace font with pre whitespace. Layers stack: ringRows (faint ink) under dotRows (accent)
 * under hotRows (ink).
 *
 * That width guarantee holds for the inputs the app produces (`frame >= 0`, positive `stream` /
 * `streamDiv`). For a negative stream cursor the JS reference appends the literal text "undefined"
 * into seat cells and this port reproduces it (see the header), so rows can then be wider.
 */
data class RoundtableMarkFrame(
    val dotRows: List<String>,
    val ringRows: List<String>,
    val hotRows: List<String>,
    val status: String,
    val flash: Int,
)

/** `asciiLogo(frame, opt)` from the reference. */
fun roundtableMark(frame: Int, options: RoundtableMarkOptions = RoundtableMarkOptions()): RoundtableMarkFrame =
    RoundtableMarkGenerator.generate(frame, options)

object RoundtableMarkGenerator {
    const val EV_SRC: String =
        """{"kind":24133,"pubkey":"npub1q8f7zk4d","content":"psbt","tags":[["p","npub1v7m9xa2"],["relay","wss://nos.lol"]],"sig":"3f9ac21d8e"}"""
    const val TX_HEX: String =
        "02000000000101e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8550100000000fdffffff02a0860100000000001600143f2b6e9d5c8a1b4e7f0d2c6a9b8e5d4c3a2f1e0b"
    val TX_DENSE: String = TX_HEX.replace(Regex("[01]"), "8")

    /** Welcome loop length in frames (advance one frame every 70ms). */
    const val LOOP: Int = 156

    // JS: `a % b` — remainder keeps the sign of the dividend. Kotlin agrees; named for visibility.
    private fun jsRem(a: Int, b: Int): Int = a % b
    private fun jsRem(a: Long, b: Long): Long = a % b

    // JS: `((x % m) + m) % m` — the non-negative modulo idiom used by the multi-table branch.
    @Suppress("unused")
    private fun posMod(x: Int, m: Int): Int = ((x % m) + m) % m

    // JS: `Math.floor(a / b)` for two integers.
    private fun jsFloorDiv(a: Int, b: Int): Int = a.floorDiv(b)

    // JS: `x || default` on a number — 0, -0 and NaN are falsy; everything else (negatives too) is kept.
    private fun jsTruthy(x: Double): Boolean = x != 0.0 && !x.isNaN()

    // JS: `str[i]` — `undefined` when `i` is outside the string. Only negative indices can occur
    // here (every index is `x % str.length`), and `str[-0]` is `str[0]`, which Kotlin's `%` matches.
    // NUL never occurs in EV_SRC or TX_DENSE (pinned by the test), so it is a safe sentinel.
    const val UNDEFINED: Char = '\u0000'
    private fun jsCharAt(s: String, i: Long): Char = if (i >= 0 && i < s.length) s[i.toInt()] else UNDEFINED

    // JS: `row += ch` — appending `undefined` writes the nine characters "undefined".
    private fun StringBuilder.appendJs(ch: Char): StringBuilder =
        if (ch == UNDEFINED) append("undefined") else append(ch)

    /** One built table: the JS object literal returned by `build(n)`. Nullable = JS `undefined`. */
    private class Table(
        val cx: Double,
        val pos: List<DoubleArray>,
        val packets: List<DoubleArray>,
        val hotSeats: BooleanArray,
        val faint: BooleanArray,
        val centerHot: Boolean,
        val wave: Double,
        val waveAt: DoubleArray?,
        val status: String,
        val relayLive: Boolean?,
        val flash: Int?,
        val kS: Double?,
    )

    @Suppress("LocalVariableName", "UNUSED_VARIABLE")
    fun generate(frame: Int, options: RoundtableMarkOptions): RoundtableMarkFrame {
        val src = EV_SRC
        val o = options
        // JS: `o.cols || 70`, `o.rows || 52`, `o.S || 22` — 0 (and NaN for S) is falsy; negatives are kept.
        val cols = if (o.cols != 0) o.cols else 70
        val rows = if (o.rows != 0) o.rows else 52
        val cw = 0.66
        val S = if (jsTruthy(o.scale)) o.scale else 22.0
        val R = S * 0.80
        val dOut = S * 0.23
        val dMid = S * 0.40
        val f = frame // JS: `frame || 0`
        val SPACING = R * 2 + dOut * 2 + 2
        val scroll = f * 0.1
        val halfW = (cols - 1) / 2.0 * cw // JS: `(cols - 1) / 2` is a double division
        val halfH = (rows - 1) / 2.0
        val waveMax = min(halfW, halfH) - 1.4

        // `solo` is always true in the reference, so `build` is only ever called with n = 0 and the
        // multi-table expressions collapse: seatN = o.seatN || 6, t = f % LOOP, cx = 0, no n*0.7 spin.
        // The per-cell logic below is unchanged.
        fun build(): Table {
            val seatN = o.seatN?.takeIf { it != 0 } ?: 6 // JS: `o.seatN || 6`
            val t = jsRem(f, LOOP) // JS: `f % LOOP` (non-solo: `((f + n*47) % LOOP + LOOP) % LOOP`)
            val cx = 0.0 // JS: solo ? 0 : n * SPACING - scroll
            fun seg(a: Int, b: Int): Double = max(0.0, min(1.0, (t - a).toDouble() / (b - a)))
            // recoil: the table draws in as the transaction leaves, then eases back
            // crisp: the table snaps in over three frames, holds, snaps back — a step, not a breath
            fun snap(x: Double): Double = if (x <= 0) 0.0 else if (x >= 1) 1.0 else x * x * (3 - 2 * x)
            fun stepIn(a: Int, b: Int, c: Int, d: Int): Double =
                snap((t - a).toDouble() / (b - a)) - snap((t - c).toDouble() / (d - c))
            val kS: Double = if (o.seating != null) {
                1.0
            } else if (o.signed != null) {
                if (o.sigDone) {
                    1 - 0.16 * (snap((jsRem(f, 60) - 2).toDouble() / 3) - snap((jsRem(f, 60) - 16).toDouble() / 3))
                } else {
                    1.0
                }
            } else {
                1 - 0.16 * stepIn(118, 121, 132, 135)
            }
            val Rk = R * kS
            val dOutK = dOut * kS
            // the seats hold their places while the table is snapped in — rotation resumes as it releases
            val spinF = if (o.seating != null || o.signed != null) 0 else f
            // JS: a negative seatN is truthy and kept; the seat loop then runs zero times and the
            // hotSeats/faint objects stay empty (every lookup falsy). The welcome windows still write
            // `hotSeats[1] = true` (a no-op on a JS object), so the arrays always have slots 0 and 1.
            val seatSlots = max(seatN, 1) + 1
            val pos = ArrayList<DoubleArray>(seatSlots)
            pos.add(doubleArrayOf(cx, 0.0))
            for (i in 0 until seatN) {
                val a = (-kotlin.math.PI / 2) + i * 2 * kotlin.math.PI / seatN +
                    (if (o.seating != null || o.signed != null) 0.0 else spinF * (if (o.calm) 0.009 else 0.026)) +
                    0.0 // JS: `(solo ? 0 : n * 0.7)`
                pos.add(doubleArrayOf(cx + markCos(a) * Rk, markSin(a) * Rk))
            }
            val signers = listOf(1, 1 + jsFloorDiv(seatN, 3), 1 + jsFloorDiv(2 * seatN, 3)) // JS: Math.floor(seatN / 3)
                .filter { x -> x >= 1 && x <= seatN }
                .distinct() // JS: `arr.indexOf(x) === i` keeps first occurrences, in order
            val packets = ArrayList<DoubleArray>()
            val hotSeats = BooleanArray(seatSlots)
            val faint = BooleanArray(seatSlots)
            var centerHot = false
            val wave = -1.0
            var status = "IDLE"
            val waveAt: DoubleArray? = null
            var flash = -1
            if (o.seating != null) {
                // JS: `!o.seating[i - 1]` — undefined past the end is falsy.
                for (i in 1..seatN) if (o.seating.getOrNull(i - 1) != true) faint[i] = true
                if (o.seating.count { it } < 2) faint[0] = true
                val relayLive = o.seating.count { it } > 1
                return Table(
                    cx = cx, pos = pos, packets = packets, hotSeats = hotSeats, faint = faint,
                    centerHot = false, wave = wave, waveAt = null, status = "SEATING",
                    relayLive = relayLive, flash = null, kS = null,
                )
            }
            fun trail(from: DoubleArray, to: DoubleArray, u: Double) {
                for (p in arrayOf(doubleArrayOf(u, 1.6), doubleArrayOf(u - 0.11, 1.2), doubleArrayOf(u - 0.22, 0.8))) {
                    if (p[0] < 0 || p[0] > 1) continue
                    packets.add(
                        doubleArrayOf(
                            from[0] + (to[0] - from[0]) * p[0],
                            from[1] + (to[1] - from[1]) * p[0],
                            p[1],
                        ),
                    )
                }
            }
            if (o.signed != null) {
                val live = ArrayList<Int>()
                for (i in 1..seatN) {
                    if (o.signed.getOrNull(i - 1) == true) live.add(i) else faint[i] = true
                }
                if (live.isEmpty()) faint[0] = true
                var wv = -1.0
                var relayHot = false
                var fl = -1
                if (o.sigDone) {
                    wv = -1.0
                    relayHot = false
                    val ph = jsRem(f, 60)
                    val snapped = ph >= 2 && ph < 18
                    fl = if (snapped) 0 else -1
                    if (snapped) for (i in 1..seatN) hotSeats[i] = true
                } else if (live.isNotEmpty()) {
                    val per = 36
                    val idx = live[jsRem(jsFloorDiv(f, per), live.size)] // JS: `live[Math.floor(f / per) % live.length]`
                    val u = (jsRem(f, per).toDouble() / per) / 0.62
                    if (u <= 1) {
                        trail(pos[idx], pos[0], u)
                        hotSeats[idx] = true
                        relayHot = u > 0.8
                    }
                }
                return Table(
                    cx = cx, pos = pos, packets = packets, hotSeats = hotSeats, faint = faint,
                    centerHot = relayHot, wave = wv, waveAt = null,
                    status = if (o.sigDone) "BROADCAST" else "SIGNING",
                    relayLive = live.isNotEmpty(), flash = fl, kS = null, // JS: kS is not returned here
                )
            }
            if (t >= 18 && t < 34) {
                status = "PROPOSAL"; hotSeats[1] = true; trail(pos[1], pos[0], seg(18, 34))
            } else if (t >= 34 && t < 42) {
                status = "RELAY"; centerHot = true; hotSeats[1] = true
            } else if (t >= 42 && t < 58) {
                status = "SHARED"; centerHot = true; hotSeats[1] = true
                val u = seg(42, 58)
                for (i in 2..seatN) trail(pos[0], pos[i], u)
            } else if (t >= 58 && t < 94) {
                status = "SIGNING"; hotSeats[1] = true
                signers.forEachIndexed { i, sIdx ->
                    val a = 58 + i * 12
                    val b = a + 12
                    if (t >= a) hotSeats[sIdx] = true
                    if (t >= a && t < b) trail(pos[sIdx], pos[0], seg(a, b))
                }
            } else if (t >= 94 && t < 102) {
                status = "THRESHOLD"; centerHot = true; hotSeats[1] = true
                signers.forEach { i -> hotSeats[i] = true }
            } else if (t >= 102 && t < 114) {
                // the relay's last act: the completed transaction back to every seat
                status = "COMPLETE"; centerHot = true; hotSeats[1] = true
                val u = seg(102, 114)
                for (i in 1..seatN) trail(pos[0], pos[i], u)
                signers.forEach { i -> hotSeats[i] = true }
            } else if (t >= 114 && t < 120) {
                // the proposer's seat is the one that sends — it flares alone, relay dark
                status = "BROADCAST"; centerHot = false; hotSeats[1] = true
            } else if (t >= 120 && t < 135) {
                // the transaction leaves the table: from every seat, straight outward along its spoke,
                // thinning as it goes and gone before the frame — the relay stays dark
                status = "BROADCAST"; centerHot = false; flash = 0
                for (i in 1..seatN) hotSeats[i] = true
            }
            return Table(
                cx = cx, pos = pos, packets = packets, hotSeats = hotSeats, faint = faint,
                centerHot = centerHot, wave = wave, waveAt = waveAt, status = status,
                relayLive = null, flash = flash, kS = kS,
            )
        }

        // JS: solo → tables = [build(0)]; the non-solo window over `first..last` is never taken.
        val tables: List<Table> = listOf(build())

        // JS: `for (r = 0; r < rows; r++)` — a negative rows/cols just runs zero times; the
        // capacities are hints only, so clamp them rather than throw on a negative.
        val dotRows = ArrayList<String>(max(rows, 0))
        val ringRows = ArrayList<String>(max(rows, 0))
        val hotRows = ArrayList<String>(max(rows, 0))
        val counters = LongArray(tables[0].pos.size) // JS: counters['s' + seat]
        // JS: `Math.floor(f * (o.stream || 1.7))` — 0 and NaN are falsy → 1.7; a negative rate is kept.
        val streamRate = o.stream?.takeIf { jsTruthy(it) } ?: 1.7
        val liveOff: Long = kotlin.math.floor(f * streamRate).toLong()
        // JS: `o.streamDiv ? Math.floor(f / o.streamDiv) : liveOff` — 0 is falsy.
        val streamDiv = o.streamDiv?.takeIf { it != 0 }
        var k: Long = if (streamDiv != null) jsFloorDiv(f, streamDiv).toLong() else liveOff
        val reach = R + dOut + 3
        val srcLen = src.length.toLong()
        val denseLen = TX_DENSE.length.toLong()
        for (r in 0 until rows) {
            val dl = StringBuilder(max(cols, 0))
            val rl = StringBuilder(max(cols, 0))
            val hl = StringBuilder(max(cols, 0))
            for (c in 0 until cols) {
                val px = (c - (cols - 1) / 2.0) * cw // JS: `(cols - 1) / 2` is a double division
                val py = (r - (rows - 1) / 2.0)
                var seat = -1
                var tb: Table? = null
                var inPacket = false
                var onWave = false
                var onRing = false
                for (T in tables) {
                    if (abs(px - T.cx) > reach) continue
                    val tKs = T.kS.let { if (it == null || it == 0.0) 1.0 else it } // JS: `T.kS || 1`
                    for (i in T.pos.indices) {
                        val rr = (if (i == 0) dMid else dOut) * tKs
                        val dx = px - T.pos[i][0]
                        val dy = py - T.pos[i][1]
                        if (dx * dx + dy * dy <= rr * rr) { seat = i; tb = T; break } // JS: `** 2`
                    }
                    if (seat >= 0) break
                    for (p in T.packets) {
                        val dx = px - p[0]
                        val dy = py - p[1]
                        if (dx * dx + dy * dy <= p[2] * p[2]) { inPacket = true; tb = T; break }
                    }
                    if (inPacket) break
                    val d = sqrt((px - T.cx) * (px - T.cx) + py * py)
                    val dw = if (T.waveAt != null) {
                        sqrt((px - T.waveAt[0]) * (px - T.waveAt[0]) + (py - T.waveAt[1]) * (py - T.waveAt[1]))
                    } else {
                        d
                    }
                    if (T.wave > 0 && abs(dw - T.wave) < 0.9) {
                        // spread thins the band: near the relay it is solid, at the edge only fragments survive
                        val spread = max(0.0, min(1.0, (T.wave - R) / (waveMax - R)))
                        val keep = ((c * 7 + r * 13) % 10) / 10.0 < 1 - spread * spread * 0.95
                        if (keep) { onWave = true; tb = T; break }
                    }
                    if (abs(d - R * tKs) < (if (cols >= 60) 0.32 else 0.5) &&
                        (c + r) % (if (cols >= 60) 3 else 2) == 0
                    ) { onRing = true; tb = T }
                }
                val isHot = inPacket || onWave ||
                    (tb != null && seat == 0 && tb.centerHot) ||
                    (tb != null && seat > 0 && tb.hotSeats[seat])
                var ch: Char
                if ((o.seating != null || o.signed != null) && seat >= 0) {
                    counters[seat] = counters[seat] + 1
                    val moving = if (seat == 0) {
                        tb != null && tb.relayLive == true // JS: `!!(tb && tb.relayLive)`
                    } else {
                        !(tb != null && tb.faint[seat]) // JS: `!(tb && tb.faint[seat])`
                    }
                    ch = jsCharAt(src, jsRem(counters[seat] + (if (moving) liveOff else 0L), srcLen))
                } else {
                    ch = jsCharAt(src, jsRem(k, srcLen))
                    k++ // JS: `src[k++ % src.length]`
                }
                // JS: `tb.flash >= 0` with flash undefined (seating tables) is false.
                val tbFlash = tb?.flash ?: -1
                if (onWave || (inPacket && tb != null && tbFlash >= 0)) {
                    ch = jsCharAt(TX_DENSE, jsRem(c * 3L + r * 17L + f, denseLen))
                }
                // broadcast: the seats stop speaking Nostr and fill with the transaction itself
                if (tb != null && tbFlash >= 0 && seat > 0) {
                    ch = jsCharAt(TX_DENSE, jsRem(c * 5L + r * 11L + jsFloorDiv(f, 5), denseLen))
                }
                if (isHot) {
                    hl.appendJs(ch); dl.append(' '); rl.append(' ')
                } else if (seat >= 0 && tb != null && tb.faint[seat]) {
                    hl.append(' '); dl.append(' '); rl.appendJs(ch)
                } else if (seat >= 0) {
                    hl.append(' '); dl.appendJs(ch); rl.append(' ')
                } else {
                    hl.append(' '); dl.append(' '); rl.append(if (onRing) '.' else ' ')
                }
            }
            dotRows.add(dl.toString()); ringRows.add(rl.toString()); hotRows.add(hl.toString())
        }
        // JS: `mid` is the table nearest cx = 0; with one table it is that table.
        val mid = tables[0]
        return RoundtableMarkFrame(
            dotRows = dotRows,
            ringRows = ringRows,
            hotRows = hotRows,
            flash = mid.flash ?: -1, // JS: `mid.flash == null ? -1 : mid.flash`
            status = mid.status,
        )
    }
}

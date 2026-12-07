/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package org.roundtable

import java.io.File
import org.roundtable.engine.EngineDeveloperLog

// An exported developer log in the browser: the files the engine wrote into the origin's private
// storage, owned here until the person has been offered the download. The Android and desktop
// hosts keep the same files and copy one into the place the person chose; a page can only be
// handed bytes, so this reads them.

private class BrowserDeveloperLogExport(private val files: EngineDeveloperLog.Exported) : RoundtableDeveloperLogExport {
    override val recordCount: ULong get() = files.recordCount
    override val highWater: ULong get() = files.highWater
    private var bundle: ByteArray? = null
    private var retired = false

    override fun toString() = "BrowserDeveloperLogExport(recordCount=$recordCount, highWater=$highWater)"

    fun bytes(format: RoundtableDeveloperLogFormat): ByteArray {
        check(!retired) { "Diagnostic export is closed" }
        return when (format) {
            RoundtableDeveloperLogFormat.JSONL -> File(files.jsonlPath).readBytes()
            RoundtableDeveloperLogFormat.TEXT -> File(files.textPath).readBytes()
            RoundtableDeveloperLogFormat.BUNDLE -> checkNotNull(bundle) { "The bundle was not made" }
        }
    }

    /** Everything the export wrote, as one archive: the records, the readable text, the description, older files. */
    fun bundle() {
        check(!retired) { "Diagnostic export is closed" }
        if (bundle != null) return
        val directory = checkNotNull(File(files.metadataPath).parentFile)
        check(directory.name.startsWith("export-") && directory.parentFile?.name == "developer-log-v2")
        val paths = listOf(files.jsonlPath, files.textPath, files.metadataPath)
        bundle = storedZip(paths.map { path ->
            val source = File(path)
            check(source.parentFile?.canonicalFile == directory.canonicalFile && source.isFile)
            source.name to source.readBytes()
        }, hostEpochMillis())
    }

    /** Only the export's own copies; the retained journal is never a cleanup target. */
    fun delete() {
        retired = true
        bundle = null
        val directories = mutableSetOf<File>()
        listOf(files.textPath, files.jsonlPath, files.metadataPath).forEach { path -> runCatching {
            val file = File(path)
            val parent = file.parentFile
            if (parent?.name?.startsWith("export-") == true && parent.parentFile?.name == "developer-log-v2") {
                if (file.isFile) file.delete()
                directories += parent
            }
        } }
        directories.forEach { directory -> runCatching { if (directory.listFiles()?.isEmpty() == true) directory.delete() } }
    }
}

private fun RoundtableDeveloperLogExport.browser(): BrowserDeveloperLogExport =
    this as? BrowserDeveloperLogExport ?: throw UnsupportedOperationException("Export belongs to another host")

/** Only the engine's own export may be wrapped. */
internal fun browserDeveloperLogExport(files: EngineDeveloperLog.Exported): RoundtableDeveloperLogExport = BrowserDeveloperLogExport(files)

internal fun bundleDeveloperLogExport(export: RoundtableDeveloperLogExport): RoundtableDeveloperLogExport =
    export.also { it.browser().bundle() }

/** The export in one format, as the bytes a page offers for download. */
internal fun developerLogExportBytes(export: RoundtableDeveloperLogExport, format: RoundtableDeveloperLogFormat): ByteArray =
    export.browser().bytes(format)

internal fun deleteDeveloperLogExport(export: RoundtableDeveloperLogExport) { export.browser().delete() }

// A ZIP archive of whole files, stored without compression. The JVM hosts use the platform's
// own ZIP writer; a browser has none a worker can call without waiting, and a log bundle is small.

private val crcTable = IntArray(256) { index ->
    var value = index
    repeat(8) { value = if (value and 1 != 0) (value ushr 1) xor 0xEDB88320.toInt() else value ushr 1 }
    value
}

private fun crc32(bytes: ByteArray): Int {
    var crc = -1
    for (byte in bytes) crc = crcTable[(crc xor byte.toInt()) and 0xff] xor (crc ushr 8)
    return crc.inv()
}

/** The ZIP format's date and time words for a moment, in UTC. The format starts at 1980. */
private fun zipDateTime(epochMillis: Long): Pair<Int, Int> {
    val seconds = epochMillis.floorDiv(1000)
    val days = seconds.floorDiv(86_400)
    val ofDay = (seconds - days * 86_400).toInt()
    // Days since 1970 to a calendar date (proleptic Gregorian).
    val z = days + 719_468
    val era = z.floorDiv(146_097)
    val dayOfEra = (z - era * 146_097).toInt()
    val yearOfEra = (dayOfEra - dayOfEra / 1_460 + dayOfEra / 36_524 - dayOfEra / 146_096) / 365
    val dayOfYear = dayOfEra - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100)
    val shifted = (5 * dayOfYear + 2) / 153
    val day = dayOfYear - (153 * shifted + 2) / 5 + 1
    val month = if (shifted < 10) shifted + 3 else shifted - 9
    val year = (yearOfEra + era * 400).toInt() + (if (month <= 2) 1 else 0)
    if (year < 1980) return (1 shl 5 or 1) to 0
    val date = ((year - 1980).coerceAtMost(127) shl 9) or (month shl 5) or day
    val time = ((ofDay / 3600) shl 11) or ((ofDay % 3600 / 60) shl 5) or (ofDay % 60 / 2)
    return date to time
}

internal fun storedZip(entries: List<Pair<String, ByteArray>>, epochMillis: Long): ByteArray {
    val (date, time) = zipDateTime(epochMillis)
    val out = java.io.ByteArrayOutputStream(entries.sumOf { it.second.size + 2 * it.first.length + 100 } + 32)
    fun short(value: Int) { out.write(value and 0xff); out.write((value ushr 8) and 0xff) }
    fun int(value: Int) { short(value and 0xffff); short(value ushr 16) }
    class Written(val name: ByteArray, val crc: Int, val size: Int, val offset: Int)
    /** What a local header and a directory record share: version, flags (names are UTF-8), stored, time, date, checksum, sizes, name length. */
    fun common(entry: Written) {
        short(20); short(0x0800); short(0); short(time); short(date)
        int(entry.crc); int(entry.size); int(entry.size); short(entry.name.size); short(0)
    }
    val written = entries.map { (name, bytes) ->
        val entry = Written(name.encodeToByteArray(), crc32(bytes), bytes.size, out.size())
        int(0x04034b50); common(entry)
        out.write(entry.name); out.write(bytes)
        entry
    }
    val directoryOffset = out.size()
    for (entry in written) {
        int(0x02014b50); short(20); common(entry)
        short(0); short(0); short(0); int(0); int(entry.offset)
        out.write(entry.name)
    }
    val directorySize = out.size() - directoryOffset
    int(0x06054b50); short(0); short(0); short(written.size); short(written.size)
    int(directorySize); int(directoryOffset); short(0)
    return out.toByteArray()
}

/* Copyright 2026 RoundTable Contributors. Licensed under the MIT License. */
package java.time

// See java/io/JavaIo.kt.

class DateTimeParseException(message: String) : RuntimeException(message)

/** A moment in UTC, with the JVM's parsing of the ISO form `2026-11-22T10:15:30.5Z`. */
class Instant private constructor(val epochSecond: Long, val nano: Int) {
    companion object {
        private val FORM = Regex("""(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?Z""")
        fun parse(text: CharSequence): Instant {
            val match = FORM.matchEntire(text) ?: throw DateTimeParseException("Text '$text' could not be parsed")
            val (year, month, day, hour, minute) = match.destructured.toList().take(5).map(String::toInt)
            val second = match.groupValues[6].ifEmpty { "0" }.toInt()
            val nano = match.groupValues[7].padEnd(9, '0').ifEmpty { "0" }.toInt()
            val leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
            val days = intArrayOf(31, if (leap) 29 else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
            if (month !in 1..12 || day !in 1..days[month - 1] || hour > 23 || minute > 59 || second > 59)
                throw DateTimeParseException("Text '$text' could not be parsed")
            // Days since 1970-01-01 in the proleptic Gregorian calendar.
            val y = (if (month <= 2) year - 1 else year).toLong()
            val era = (if (y >= 0) y else y - 399) / 400
            val yearOfEra = y - era * 400
            val dayOfYear = (153 * (month + (if (month > 2) -3 else 9)) + 2) / 5 + day - 1
            val dayOfEra = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear
            val epochDay = era * 146_097 + dayOfEra - 719_468
            return Instant(epochDay * 86_400 + hour * 3_600 + minute * 60 + second, nano)
        }
    }
}

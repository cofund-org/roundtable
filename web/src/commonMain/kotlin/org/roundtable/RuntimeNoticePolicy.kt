package org.roundtable

/**
 * The top notice is reserved for failures that need a person's attention.
 * Relay delivery, retries, partial outages, and background recovery are
 * internal reliability work and belong in the page's progress projection.
 */
internal fun topBarRuntimeNotice(notice: String): String? = notice.takeIf {
    it.contains("unavailable", ignoreCase = true) ||
        it.contains("could not", ignoreCase = true) ||
        it.contains("refused this table", ignoreCase = true)
}

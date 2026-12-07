/*
 * Copyright 2026 Bitcoin MDK contributors.
 * Licensed under the Apache License, Version 2.0.
 */
package org.roundtable

/**
 * Process-local provenance for the review currently on screen. A generation is bound to the
 * authenticated attachment digest only after admission succeeds; it is never part of invitation
 * facts or identity.
 */
internal class InvitationImportSourceLedger {
    class Ticket internal constructor(
        val generation: Long,
        val source: RoundtableInvitationSource,
    )

    private data class Record(
        val generation: Long,
        val attachmentDigest: String,
        val source: RoundtableInvitationSource,
    )

    private var nextGeneration = 0L
    private var completed: Ticket? = null
    private var record: Record? = null

    @Synchronized
    fun start(source: RoundtableInvitationSource): Ticket =
        Ticket(++nextGeneration, source)

    @Synchronized
    fun complete(ticket: Ticket?) {
        completed = ticket
    }

    @Synchronized
    fun reject(ticket: Ticket?) {
        val rejectedGeneration = ticket?.generation ?: return
        if ((completed?.generation ?: Long.MAX_VALUE) <= rejectedGeneration) completed = null
    }

    @Synchronized
    fun sourceFor(attachmentDigest: String?): RoundtableInvitationSource {
        if (attachmentDigest == null) {
            record = null
            return RoundtableInvitationSource.UNKNOWN
        }
        completed?.let { ticket ->
            record = Record(ticket.generation, attachmentDigest, ticket.source)
            completed = null
        }
        val current = record
            ?.takeIf {
                it.attachmentDigest == attachmentDigest &&
                    it.generation <= nextGeneration
            }
        if (current == null) record = null
        return current?.source ?: RoundtableInvitationSource.UNKNOWN
    }

    @Synchronized
    fun noteCurrent(
        attachmentDigest: String,
        source: RoundtableInvitationSource,
    ): RoundtableInvitationSource {
        record = Record(++nextGeneration, attachmentDigest, source)
        completed = null
        return source
    }
}

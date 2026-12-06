package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import java.security.SecureRandom
import java.util.Base64

/**
 * D-169: transport-independent reference mailbox, no network listener.
 * An operator may not infer authentication from mailbox admission.
 * This stores only bounded transient envelopes and public lookup hints.
 * Deployment/authenticated transport and operator policy are separate.
 */
class PersonalVpnRendezvousMailbox(
    private val clock: Clock = Clock.MONOTONIC,
    private val random: SecureRandom = SecureRandom(),
) {
    class Ticket internal constructor(internal val id: String, internal val receive: String)
    class Delivery internal constructor(internal val id: String, internal val reply: String, val wire: ByteArray)
    private data class Entry(
        val created: Long, val server: String, val request: ByteArray,
        val receive: String, val reply: String,
        var delivered: Boolean = false, var response: ByteArray? = null,
    )
    private val entries = LinkedHashMap<String, Entry>()

    @Synchronized fun submit(wire: ByteArray): Ticket? {
        expire()
        if (entries.size >= 64 || PersonalVpnRendezvous.requestedClient(wire) == null) return null
        val server = Base64.getEncoder().encodeToString(wire.copyOfRange(1, 33))
        if (entries.values.count { it.server == server } >= 16) return null
        val id = token()
        if (entries.containsKey(id)) return null
        val receive = token()
        entries[id] = Entry(clock.nowMillis(), server, wire.copyOf(), receive, token())
        return Ticket(id, receive)
    }

    @Synchronized fun next(serverPublicKey: String): Delivery? {
        expire()
        val item = entries.entries.firstOrNull { it.value.server == serverPublicKey && !it.value.delivered } ?: return null
        item.value.delivered = true
        return Delivery(item.key, item.value.reply, item.value.request.copyOf())
    }

    @Synchronized fun respond(delivery: Delivery, wire: ByteArray): Boolean {
        expire()
        val item = entries[delivery.id] ?: return false
        if (!item.delivered || item.reply != delivery.reply || item.response != null || wire.size !in 30..PersonalVpnRendezvous.MAX_RESPONSE) return false
        item.response = wire.copyOf()
        return true
    }

    @Synchronized fun receive(ticket: Ticket): ByteArray? {
        expire()
        val item = entries[ticket.id] ?: return null
        if (item.receive != ticket.receive) return null
        val response = item.response ?: return null
        entries.remove(ticket.id)
        return response
    }

    @Synchronized fun cancel(ticket: Ticket) {
        if (entries[ticket.id]?.receive == ticket.receive) entries.remove(ticket.id)
    }

    private fun token() = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32).also(random::nextBytes))
    private fun expire() {
        val now = clock.nowMillis()
        entries.entries.removeAll { now - it.value.created !in 0L until PersonalVpnRendezvous.LIFETIME_MS }
    }
}

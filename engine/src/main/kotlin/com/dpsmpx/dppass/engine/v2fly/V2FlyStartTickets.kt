package com.dpsmpx.dppass.engine.v2fly

import com.dpsmpx.dppass.core.ProfileId
import java.lang.ref.WeakReference
import java.util.UUID

/** Process-local authority for one consent → dispatch → service start. Only the nonce leaves the process. */
class V2FlyStartTickets<T : Any>(private val now: () -> Long) {
    class Selection<T : Any>(val config: T, val profile: ProfileId, val engine: ComparisonEngine) {
        fun matches(current: T?, selected: ProfileId?): Boolean = config === current && profile == selected
    }

    private class Ticket<T : Any>(val revision: Long, config: T, val profile: ProfileId, val engine: ComparisonEngine, val issued: Long) {
        val nonce = UUID.randomUUID().toString()
        val config = WeakReference(config)
        var last = issued
        var dispatched = false
    }

    private var pending: Ticket<T>? = null

    @Synchronized
    fun issue(revision: Long, config: T, profile: ProfileId, engine: ComparisonEngine): String? {
        val time = now()
        if (time < 0 || current(time, revision) != null) return null
        return Ticket(revision, config, profile, engine, time).also { pending = it }.nonce
    }

    @Synchronized
    fun dispatch(nonce: String, revision: Long, config: T?, profile: ProfileId?): Boolean {
        val ticket = matching(nonce, revision, config, profile) ?: return false
        if (ticket.dispatched) return false
        ticket.dispatched = true
        return true
    }

    @Synchronized
    fun take(nonce: String?, revision: Long, config: T?, profile: ProfileId?): Selection<T>? {
        val ticket = matching(nonce, revision, config, profile) ?: return null
        pending = null
        if (!ticket.dispatched || config == null) return null
        return Selection(config, ticket.profile, ticket.engine)
    }

    @Synchronized
    fun discard(nonce: String?) {
        if (pending?.nonce == nonce) pending = null
    }

    @Synchronized
    fun clear() { pending = null }

    private fun matching(nonce: String?, revision: Long, config: T?, profile: ProfileId?): Ticket<T>? {
        val ticket = pending ?: return null
        if (ticket.nonce != nonce) return null
        if (current(now(), revision) == null || config == null || ticket.config.get() !== config || ticket.profile != profile) {
            pending = null
            return null
        }
        return ticket
    }

    private fun current(time: Long, revision: Long): Ticket<T>? {
        val ticket = pending ?: return null
        if (time < ticket.last || time - ticket.issued >= 30_000L || ticket.revision != revision) {
            pending = null
            return null
        }
        ticket.last = time
        return ticket
    }
}

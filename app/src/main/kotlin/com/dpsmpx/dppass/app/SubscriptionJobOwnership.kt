package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.Zapret2Backend
import kotlinx.coroutines.CancellationException
import java.util.UUID

/** Main-thread-owned identity of a JobScheduler run. */
internal class SubscriptionJobOwnership {
    class Token internal constructor(val id: Int)
    private var current: Token? = null

    fun begin(id: Int): Token = Token(id).also { current = it }

    fun finish(token: Token): Boolean {
        if (current !== token) return false
        current = null
        return true
    }

    fun stop(id: Int): Boolean {
        if (current?.id != id) return false
        current = null
        return true
    }

    fun clear() { current = null }
}

internal object SubscriptionReconnectGuard {
    fun eligible(
        snapshot: TunnelState.StatusSnapshot, backend: Zapret2Backend,
        relaySelected: Boolean,
    ): Boolean =
        snapshot.status is TunnelStatus.Connected && backend == Zapret2Backend.OFF && !relaySelected

    fun current(
        expectedRevision: Long, snapshot: TunnelState.StatusSnapshot,
        backend: Zapret2Backend, relaySelected: Boolean,
    ): Boolean =
        snapshot.revision == expectedRevision && eligible(snapshot, backend, relaySelected)
}

/** Reminder delivery is secondary to the accepted subscription and tunnel recovery. */
internal fun syncSubscriptionExpiry(sync: () -> Unit, onFailure: () -> Unit) {
    try {
        sync()
    } catch (cancelled: CancellationException) {
        throw cancelled
    } catch (_: Exception) {
        onFailure()
    }
}

/** One process-local command; a matching delivery consumes it even if no longer eligible. */
internal class SubscriptionReconnectTickets<T : Any> {
    private data class Pending<T>(val nonce: String, val revision: Long, val config: T)
    private var pending: Pending<T>? = null

    @Synchronized
    fun issue(revision: Long, config: T): String = UUID.randomUUID().toString().also {
        pending = Pending(it, revision, config)
    }

    @Synchronized
    fun consume(nonce: String?, revision: Long, current: T?): Boolean {
        val ticket = pending ?: return false
        if (ticket.nonce != nonce) return false
        pending = null
        return ticket.revision == revision && ticket.config === current
    }

    @Synchronized
    fun discard(nonce: String) {
        if (pending?.nonce == nonce) pending = null
    }
}

package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.PersonalVpnRelayHttps
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerHttps
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

/** Process-only, exact confirmed assignment. No key/assignment in Intent. */
internal class PersonalVpnClientStartTickets(private val now: () -> Long) {
    class BrokerOptions private constructor(val origin: String, val capability: Secret) {
        companion object {
            fun create(origin: String, capability: Secret): BrokerOptions? =
                if (PersonalVpnRendezvousBrokerHttps.validConfiguration(origin, capability)) BrokerOptions(origin, capability) else null
        }
    }

    class RelayOptions private constructor(
        val origin: String, val capability: Secret, val persistent: Boolean, val directFirst: Boolean,
        val recovery: Secret?, val returnDirect: Boolean,
    ) {
        companion object {
            fun create(
                origin: String, capability: Secret, persistent: Boolean = false, directFirst: Boolean = false,
                recovery: Secret? = null, returnDirect: Boolean = false,
            ): RelayOptions? =
                if (PersonalVpnRelayHttps.create(origin, capability) != null && (!returnDirect || recovery != null) &&
                    (
                        recovery == null || (
                            recovery != capability &&
                                PersonalVpnRendezvousBrokerHttps.validConfiguration(origin, recovery)
                            )
                        )
                ) {
                    RelayOptions(origin, capability, persistent, directFirst, recovery, returnDirect)
                } else {
                    null
                }
        }
    }

    class Request(
        val assignment: PersonalVpnClientConfig.Assignment,
        val broker: BrokerOptions? = null,
        val relay: RelayOptions? = null,
    ) {
        init { require(broker == null || relay == null) }
    }

    /** Confirmation starts before the Android consent dialog, not after it.
     * Returning to an equal-valued Idle state does not renew confirmation. */
    class Confirmation(val request: Request, val snapshot: TunnelState.StatusSnapshot, val issued: Long) {
        private val consumed = AtomicBoolean(false)

        fun current(snapshot: TunnelState.StatusSnapshot, now: Long): Boolean =
            !consumed.get() && this.snapshot.status == TunnelStatus.Idle && this.snapshot == snapshot &&
                validAge(issued, now)

        internal fun consume(snapshot: TunnelState.StatusSnapshot, now: Long): Boolean =
            current(snapshot, now) && consumed.compareAndSet(false, true)
    }

    private class Ticket(val id: String, val issued: Long, val revision: Long, val request: Request)
    private var pending: Ticket? = null

    @Synchronized fun issue(confirmation: Confirmation, current: TunnelState.StatusSnapshot): String? {
        val time = now()
        expire(time)
        if (pending != null || !confirmation.consume(current, time)) return null
        return UUID.randomUUID().toString().also {
            pending = Ticket(it, confirmation.issued, current.revision, confirmation.request)
        }
    }

    @Synchronized fun take(id: String?, current: TunnelState.StatusSnapshot): Request? {
        expire(now())
        val ticket = pending ?: return null
        if (ticket.id != id) return null
        pending = null
        return ticket.request.takeIf { current.status == TunnelStatus.Idle && current.revision == ticket.revision }
    }

    @Synchronized fun discard(id: String?) {
        if (pending?.id == id) pending = null
    }

    @Synchronized fun clear() { pending = null }

    private fun expire(time: Long) {
        val ticket = pending ?: return
        if (!validAge(ticket.issued, time)) pending = null
    }

    companion object {
        const val CONFIRMATION_TTL_MS = 30_000L
        private fun validAge(issued: Long, now: Long): Boolean =
            issued >= 0 && now >= issued && now - issued < CONFIRMATION_TTL_MS
    }
}

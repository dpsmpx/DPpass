package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import java.util.UUID
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerHttps
import com.dpsmpx.dppass.connection.PersonalVpnRelayHttps

/** Process-only, exact confirmed assignment. No key/assignment in Intent. */
internal class PersonalVpnClientStartTickets(private val now: () -> Long) {
    class BrokerOptions private constructor(val origin: String, val capability: Secret) {
        companion object {
            fun create(origin: String, capability: Secret): BrokerOptions? =
                if (PersonalVpnRendezvousBrokerHttps.validConfiguration(origin, capability)) BrokerOptions(origin, capability) else null
        }
    }

    class RelayOptions private constructor(val origin: String, val capability: Secret, val persistent: Boolean, val directFirst: Boolean, val recovery: Secret?, val returnDirect: Boolean) {
        companion object {
            fun create(origin: String, capability: Secret, persistent: Boolean = false, directFirst: Boolean = false,
                recovery: Secret? = null, returnDirect: Boolean = false,
            ): RelayOptions? =
                if (PersonalVpnRelayHttps.create(origin, capability) != null && (!returnDirect || recovery != null) &&
                    (recovery == null || (recovery.reveal() != capability.reveal() &&
                        PersonalVpnRendezvousBrokerHttps.validConfiguration(origin, recovery))))
                    RelayOptions(origin, capability, persistent, directFirst, recovery, returnDirect) else null
        }
    }

    class Request(
        val assignment: PersonalVpnClientConfig.Assignment,
        val broker: BrokerOptions? = null,
        val relay: RelayOptions? = null,
    ) {
        init { require(broker == null || relay == null) }
    }

    private class Ticket(val id: String, val issued: Long, val request: Request)
    private var pending: Ticket? = null

    @Synchronized fun issue(request: Request): String? {
        expire()
        if (pending != null) return null
        return UUID.randomUUID().toString().also { pending = Ticket(it, now(), request) }
    }

    @Synchronized fun take(id: String?): Request? {
        expire()
        val ticket = pending ?: return null
        if (ticket.id != id) return null
        pending = null
        return ticket.request
    }

    @Synchronized fun discard(id: String?) {
        if (pending?.id == id) pending = null
    }

    @Synchronized fun clear() { pending = null }

    private fun expire() {
        val ticket = pending ?: return
        val time = now()
        if (time < ticket.issued || time - ticket.issued >= 30_000L) pending = null
    }
}

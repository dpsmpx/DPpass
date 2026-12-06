package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import java.util.UUID

/** Process-only, exact confirmed assignment. No key/assignment in Intent. */
internal class PersonalVpnClientStartTickets(private val now: () -> Long) {
    private class Ticket(val id: String, val issued: Long, val assignment: PersonalVpnClientConfig.Assignment)
    private var pending: Ticket? = null

    @Synchronized fun issue(assignment: PersonalVpnClientConfig.Assignment): String? {
        expire()
        if (pending != null) return null
        return UUID.randomUUID().toString().also { pending = Ticket(it, now(), assignment) }
    }

    @Synchronized fun take(id: String?): PersonalVpnClientConfig.Assignment? {
        expire()
        val ticket = pending ?: return null
        if (ticket.id != id) return null
        pending = null
        return ticket.assignment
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

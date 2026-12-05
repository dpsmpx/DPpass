package com.dpsmpx.dppass.app

import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/** D-164: process-owned session, no secrets or executable in Intent. */
internal class PersonalVpnRunOwner(private val now: () -> Long) {
    enum class Phase { IDLE, PENDING, STARTING, READY, STOPPING, CLEANUP_PENDING, FAILED }
    data class Snapshot(val phase: Phase, val id: String? = null)
    class Request internal constructor(val id: String, val port: Int, val dns: String, internal val issued: Long) {
        internal val cancelled = AtomicBoolean(false)
    }

    private val flow = MutableStateFlow(Snapshot(Phase.IDLE))
    val state = flow.asStateFlow()
    private var current: Request? = null

    @Synchronized fun offer(port: Int, dns: String): Request? {
        expirePending()
        if (current != null) return null
        return Request(UUID.randomUUID().toString(), port, dns, now()).also {
            current = it
            flow.value = Snapshot(Phase.PENDING, it.id)
        }
    }

    @Synchronized fun take(id: String?): Request? {
        expirePending()
        val r = current ?: return null
        if (r.id != id || flow.value.phase != Phase.PENDING) return null
        flow.value = Snapshot(Phase.STARTING, r.id)
        return r
    }

    @Synchronized fun stop(id: String?) {
        val r = current ?: return
        if (r.id != id) return
        r.cancelled.set(true)
        if (flow.value.phase == Phase.PENDING) {
            current = null
            flow.value = Snapshot(Phase.IDLE)
        } else if (flow.value.phase != Phase.CLEANUP_PENDING) {
            flow.value = Snapshot(Phase.STOPPING, r.id)
        }
    }

    @Synchronized fun ready(r: Request): Boolean {
        if (current !== r || r.cancelled.get() || flow.value.phase != Phase.STARTING) return false
        flow.value = Snapshot(Phase.READY, r.id)
        return true
    }

    @Synchronized fun stopping(r: Request) {
        if (current === r) flow.value = Snapshot(Phase.STOPPING, r.id)
    }

    @Synchronized fun finish(r: Request, cleaned: Boolean, failed: Boolean) {
        if (current !== r) return
        if (!cleaned) {
            flow.value = Snapshot(Phase.CLEANUP_PENDING, r.id)
            return
        }
        current = null
        flow.value = Snapshot(if (failed) Phase.FAILED else Phase.IDLE)
    }

    @Synchronized fun retry(id: String?): Request? {
        val r = current ?: return null
        if (r.id != id || flow.value.phase != Phase.CLEANUP_PENDING) return null
        flow.value = Snapshot(Phase.STOPPING, r.id)
        return r
    }

    @Synchronized fun expirePending() {
        val r = current ?: return
        if (flow.value.phase != Phase.PENDING) return
        val time = now()
        if (time < r.issued || time - r.issued >= 30_000L) {
            r.cancelled.set(true)
            current = null
            flow.value = Snapshot(Phase.FAILED)
        }
    }
}

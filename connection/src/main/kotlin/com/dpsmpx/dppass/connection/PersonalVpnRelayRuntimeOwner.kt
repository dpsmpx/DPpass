package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.engine.PersonalVpnRelaySocketProtector
import com.dpsmpx.dppass.engine.SocketProtector
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import java.io.IOException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * One explicit client relay attempt. Attach on a worker before core start;
 * reserve loopback destination before preparation; the native callback
 * connects the exact socket. A caller-owned coroutine pumps it concurrently
 * with the engine health probe. No automatic retry or fallback.
 */
class PersonalVpnRelayRuntimeOwner private constructor(
    private val handoff: PersonalVpnRelayPortHandoff,
    private val transport: PersonalVpnRelaySession.Transport,
    private val physicalCurrent: () -> Boolean,
    private val retired: AtomicBoolean,
) : PersonalVpnRelaySocketProtector, AutoCloseable {
    private val claimed = AtomicBoolean(false)
    private val pumping = AtomicBoolean(false)
    private val stopRequested = AtomicBoolean(false)

    @Volatile private var session: PersonalVpnRelaySession? = null
    override val relayPort: Int get() = handoff.relayPort

    // The handoff can already have transferred its socket to the session.
    // A throwing native callback must retire both possible owners.
    private inline fun guarded(action: () -> Boolean): Boolean = try {
        action()
    } catch (failure: LinkageError) {
        close()
        throw failure
    } catch (failure: RuntimeException) {
        close()
        throw failure
    }

    internal fun current(): Boolean = guarded {
        if (retired.get() || stopRequested.get()) return false
        if (!physicalCurrent()) {
            close()
            false
        } else {
            !retired.get() && !stopRequested.get()
        }
    }
    internal fun claimRuntime(): Boolean = current() && claimed.compareAndSet(false, true) && current()
    internal fun ready(): Boolean = current() && session?.runtimeCurrent() == true && current()

    /** Local transport liveness only; never a WireGuard authentication proof. */
    fun isReady(): Boolean = ready()
    override fun protect(socketFd: Int): Boolean = guarded { current() && handoff.protect(socketFd) && current() }
    override fun relaySocketBound(sourcePort: Int): Boolean =
        guarded { current() && claimed.get() && handoff.relaySocketBound(sourcePort) && current() }

    /** Single pump, caller-owned scope. Network loss or cancellation retires
     * the local socket; no stale-network DETACH. Explicit requestStop allows
     * one graceful DETACH on the still-current generation. */
    suspend fun pump(): PersonalVpnRelaySession.Cleanup {
        if (!pumping.compareAndSet(false, true)) return PersonalVpnRelaySession.Cleanup.ALREADY_CLOSED
        // Claim and cleanup surround dispatch: cancellation before IO entry must
        // release the reserved socket too. Duplicate callers never own cleanup.
        return try {
            withContext(Dispatchers.IO) { pumpOwned() }
        } finally {
            close()
        }
    }

    private suspend fun pumpOwned(): PersonalVpnRelaySession.Cleanup {
        val context = currentCoroutineContext()
        var local: PersonalVpnRelaySession? = null
        for (sample in 0 until 400) {
            currentCoroutineContext().ensureActive()
            if (current()) {
                val socket = handoff.takeSocket()
                if (socket != null) {
                    // takeSocket transfers ownership; even a throwing callback must not leak it.
                    try {
                        local = PersonalVpnRelaySession.startAttached(socket, transport, physicalCurrent) {
                            context.ensureActive()
                        }
                    } finally {
                        if (local == null) socket.close()
                    }
                    if (local == null) return PersonalVpnRelaySession.Cleanup.UNCONFIRMED
                    session = local
                    if (retired.get() || !physicalCurrent()) {
                        local.invalidate()
                        return PersonalVpnRelaySession.Cleanup.UNCONFIRMED
                    }
                }
            }
            if (local != null || !current()) break
            delay(25)
        }
        val active = local
        if (active == null) {
            // No native source arrived. Graceful retirement is still
            // possible, because ATTACH was confirmed before startup.
            currentCoroutineContext().ensureActive()
            if (stopRequested.get() && !retired.get() && physicalCurrent()) {
                handoff.close()
                currentCoroutineContext().ensureActive()
                if (!physicalCurrent()) return PersonalVpnRelaySession.Cleanup.UNCONFIRMED
                currentCoroutineContext().ensureActive()
                val reply = try { transport.exchange(Kind.DETACH, ByteArray(0)) } catch (_: IOException) { null }
                currentCoroutineContext().ensureActive()
                val owned = physicalCurrent()
                context.ensureActive()
                return if (owned && reply?.kind == Kind.ACCEPTED && reply.payload.isEmpty()) {
                    PersonalVpnRelaySession.Cleanup.CONFIRMED
                } else {
                    PersonalVpnRelaySession.Cleanup.UNCONFIRMED
                }
            }
            return PersonalVpnRelaySession.Cleanup.UNCONFIRMED
        }
        while (true) {
            currentCoroutineContext().ensureActive()
            if (!current()) break
            currentCoroutineContext().ensureActive()
            if (active.step().state != PersonalVpnRelaySession.State.ACTIVE) break
        }
        currentCoroutineContext().ensureActive()
        return if (stopRequested.get() && !retired.get() && physicalCurrent()) {
            currentCoroutineContext().ensureActive()
            active.stop()
        } else {
            PersonalVpnRelaySession.Cleanup.UNCONFIRMED
        }
    }

    fun requestStop() { stopRequested.set(true) }

    override fun close() {
        retired.set(true)
        handoff.retireRuntimeSocket()
        session?.invalidate()
    }

    companion object {
        /** Call outside UI thread. Ownership is local and per attempt.
         * Failure of attach is ambiguous and never retried. */
        fun create(
            transport: PersonalVpnRelaySession.Transport, protection: SocketProtector, physicalCurrent: () -> Boolean,
        ): PersonalVpnRelayRuntimeOwner? {
            val retired = AtomicBoolean(false)

            // A lost physical generation cannot become current again in this attempt.
            fun live(): Boolean {
                if (retired.get()) return false
                if (!physicalCurrent()) retired.set(true)
                return !retired.get()
            }
            val h = PersonalVpnRelayPortHandoff.create(protection, ::live) ?: return null
            var retained = false
            try {
                if (!live() || !transport.attach() || !live()) return null
                val result = PersonalVpnRelayRuntimeOwner(h, transport, ::live, retired)
                retained = true
                return result
            } catch (_: IOException) {
                return null
            } finally {
                if (!retained) h.close()
            }
        }

        fun create(transport: PersonalVpnRelayHttps, protection: SocketProtector, physicalCurrent: () -> Boolean): PersonalVpnRelayRuntimeOwner? =
            create(
                object : PersonalVpnRelaySession.Transport {
                    override val duplex = true
                    override fun attach() = transport.attach()
                    override fun exchange(kind: Kind, payload: ByteArray) = transport.exchange(kind, payload)
                },
                protection, physicalCurrent,
            )
    }
}

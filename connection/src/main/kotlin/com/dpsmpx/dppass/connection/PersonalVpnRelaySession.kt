package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayDatagram.Result
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.CancellationException
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * B5.25: explicit owner of one relay role and one connected UDP adapter.
 * Start, step and stop belong to one worker thread. invalidate() may be
 * called by a network/lifecycle callback on another thread. No background
 * worker, automatic reconnect, credential refresh or direct fallback.
 * A healthy step only proves transport progress, not WG authentication.
 */
class PersonalVpnRelaySession private constructor(
    private val adapter: PersonalVpnRelayDatagram,
    private val transport: Transport,
    private val current: () -> Boolean,
    private val invalid: AtomicBoolean,
    private val workerCheck: () -> Unit,
    val localPort: Int,
) : AutoCloseable {
    interface Transport {
        /** Explicit protocol support; legacy/test transports keep separate operations. */
        val duplex: Boolean get() = false
        val batching: Boolean get() = false
        fun attach(): Boolean
        fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame?
    }

    enum class State { ACTIVE, STALE, FAILED, STOPPED }
    enum class Cleanup { CONFIRMED, UNCONFIRMED, ALREADY_CLOSED }
    data class Step(
        val state: State, val upload: Result?, val download: Result?,
        val sentPackets: Int = if (upload == Result.FORWARDED) 1 else 0,
        val receivedPackets: Int = if (download == Result.FORWARDED) 1 else 0,
        val droppedPackets: Int = if (upload == Result.DROPPED) 1 else 0,
    )

    private val status = AtomicReference(State.ACTIVE)
    private val claimed = AtomicBoolean(false)
    val state: State get() = status.get()

    private fun live(): Boolean = !invalid.get() && current() && !invalid.get()

    private fun checkCurrent(): Boolean {
        if (state != State.ACTIVE) return false
        try {
            if (!live()) invalidate()
        } catch (failure: LinkageError) {
            invalidate()
            throw failure
        } catch (failure: RuntimeException) {
            invalidate()
            throw failure
        }
        return state == State.ACTIVE
    }

    /** Single runtime preparation; an attached transport alone never
     * proves an authenticated WireGuard connection. */
    internal fun claimRuntime(): Boolean = checkCurrent() && claimed.compareAndSet(false, true) && checkCurrent()

    internal fun runtimeCurrent(): Boolean = checkCurrent()

    private fun accept(result: Result): Boolean {
        if (!checkCurrent()) return false
        if (result == Result.FAILED || result == Result.CLOSED) {
            failSession()
            return false
        }
        return true
    }

    private fun failSession() {
        if (status.compareAndSet(State.ACTIVE, State.FAILED)) adapter.close()
    }

    /** One bounded exchange step; no retry on ambiguous failure.
     * Exceptions remain visible to the caller but cannot leave an active
     * session behind. Cancellation and lost ownership are retirement,
     * not evidence of a failed remote transport.
     */
    fun step(): Step = try {
        stepOwned()
    } catch (failure: LinkageError) {
        if (invalid.get()) invalidate() else failSession()
        throw failure
    } catch (failure: RuntimeException) {
        if (failure is CancellationException || invalid.get()) invalidate() else failSession()
        throw failure
    }

    private fun stepOwned(): Step {
        workerCheck()
        if (!checkCurrent()) return Step(state, null, null)
        workerCheck()
        if (transport.batching) {
            val result = adapter.batchStep()
            if (accept(result.upload) && result.download != null) accept(result.download)
            return Step(state, result.upload, result.download, result.sent, result.received, result.dropped)
        }
        if (transport.duplex) {
            val (up, down) = adapter.duplexStep()
            if (accept(up) && down != null) accept(down)
            return Step(state, up, down)
        }
        val up = adapter.upload()
        if (!accept(up)) return Step(state, up, null)
        val down = adapter.download()
        accept(down)
        return Step(state, up, down)
    }

    /** Immediately retire the local socket, even during a blocking step.
     * An already issued HTTPS request may have completed remotely.
     * Never attempt network cleanup via a stale physical generation.
     */
    fun invalidate() {
        invalid.set(true)
        status.compareAndSet(State.ACTIVE, State.STALE)
        adapter.close()
    }

    /** Explicit graceful stop, called only by the worker. Local resources
     * are closed first. Remote retirement is confirmed only by ACCEPTED.
     * Ambiguous failures require operator revoke or pair expiry.
     */
    fun stop(): Cleanup {
        workerCheck()
        if (!checkCurrent()) return Cleanup.ALREADY_CLOSED
        workerCheck()
        if (!status.compareAndSet(State.ACTIVE, State.STOPPED)) return Cleanup.ALREADY_CLOSED
        adapter.close()
        if (!live()) return Cleanup.UNCONFIRMED
        workerCheck()
        val reply = try { transport.exchange(Kind.DETACH, ByteArray(0)) } catch (_: IOException) { null }
        workerCheck()
        val owned = live()
        workerCheck()
        return if (owned && reply?.kind == Kind.ACCEPTED && reply.payload.isEmpty()) Cleanup.CONFIRMED else Cleanup.UNCONFIRMED
    }

    /** Nonblocking local retirement only; remote cleanup is explicit stop. */
    override fun close() = invalidate()

    companion object {
        /** Ownership transfers once the socket passes adapter validation.
         * A failed or ambiguous attach closes the socket; no retry.
         */
        fun start(socket: DatagramSocket, transport: Transport, current: () -> Boolean): PersonalVpnRelaySession? =
            startInternal(socket, transport, current, true)

        internal fun startAttached(
            socket: DatagramSocket, transport: Transport, current: () -> Boolean,
            workerCheck: () -> Unit = {},
        ): PersonalVpnRelaySession? = startInternal(socket, transport, current, false, workerCheck = workerCheck)

        internal fun startLocalServer(
            socket: DatagramSocket, address: InetAddress, transport: Transport,
            current: () -> Boolean,
        ): PersonalVpnRelaySession? = startInternal(socket, transport, current, true, address)

        private fun startInternal(
            socket: DatagramSocket, transport: Transport, current: () -> Boolean,
            attach: Boolean, localAddress: InetAddress? = null,
            workerCheck: () -> Unit = {},
        ): PersonalVpnRelaySession? {
            val invalid = AtomicBoolean(false)
            fun live(): Boolean {
                if (invalid.get()) return false
                try {
                    if (!current()) invalid.set(true)
                    return !invalid.get()
                } catch (failure: LinkageError) {
                    invalid.set(true)
                    throw failure
                } catch (failure: RuntimeException) {
                    invalid.set(true)
                    throw failure
                }
            }
            workerCheck()
            if (!live()) return null
            workerCheck()
            val localPort = socket.localPort
            // Only the pump invokes the coroutine guard. Native liveness
            // queries continue to use the physical predicate alone.
            val exchange: (Kind, ByteArray) -> PersonalVpnRelayFrames.Frame? = { kind, payload ->
                workerCheck()
                val owned = live()
                workerCheck()
                if (!owned) {
                    null
                } else {
                    val reply = transport.exchange(kind, payload)
                    workerCheck()
                    val stillOwned = live()
                    workerCheck()
                    reply.takeIf { stillOwned }
                }
            }
            val adapter = PersonalVpnRelayDatagram.createLocal(socket, localAddress, exchange) {
                workerCheck()
                val owned = live()
                workerCheck()
                owned
            } ?: return null
            var retained = false
            try {
                if (!live() || (attach && !transport.attach()) || !live()) return null
                workerCheck()
                val session = PersonalVpnRelaySession(adapter, transport, ::live, invalid, workerCheck, localPort)
                retained = true
                return session
            } catch (_: IOException) {
                return null
            } finally {
                if (!retained) adapter.close()
            }
        }

        fun start(socket: DatagramSocket, transport: PersonalVpnRelayHttps, current: () -> Boolean): PersonalVpnRelaySession? =
            start(
                socket,
                object : Transport {
                    override val duplex = true
                    override fun attach() = transport.attach()
                    override fun exchange(kind: Kind, payload: ByteArray) = transport.exchange(kind, payload)
                },
                current,
            )
    }
}

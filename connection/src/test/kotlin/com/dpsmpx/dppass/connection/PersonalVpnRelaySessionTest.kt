package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayDatagram.Result
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.connection.PersonalVpnRelaySession.Cleanup
import com.dpsmpx.dppass.connection.PersonalVpnRelaySession.State
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.CancellationException
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRelaySessionTest {
    private val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private fun udp() = DatagramSocket(InetSocketAddress(loop, 0))
    private fun frame(kind: Kind, payload: ByteArray = ByteArray(0)) =
        assertNotNull(PersonalVpnRelayFrames.decode(PersonalVpnRelayFrames.encode(kind, payload)))
    private fun connect(a: DatagramSocket, b: DatagramSocket) {
        a.connect(loop, b.localPort)
        b.connect(loop, a.localPort)
    }
    private class Fake(
        private val attaching: () -> Boolean = { true },
        private val reply: (Kind, ByteArray) -> PersonalVpnRelayFrames.Frame?,
    ) : PersonalVpnRelaySession.Transport {
        var attaches = 0
        val operations = mutableListOf<Kind>()
        override fun attach(): Boolean { attaches++; return attaching() }
        override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? {
            operations.add(kind)
            return reply(kind, payload)
        }
    }

    @Test fun gracefulStopDetachesOnceAndClosesSocket() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                val transport = Fake { kind, _ -> frame(if (kind == Kind.RECEIVE) Kind.UNAVAILABLE else Kind.ACCEPTED) }
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                val packet = ByteArray(64)
                peer.send(DatagramPacket(packet, packet.size, loop, socket.localPort))
                val step = session.step()
                assertEquals(State.ACTIVE, step.state)
                assertEquals(Result.FORWARDED, step.upload)
                assertEquals(Result.IDLE, step.download)
                assertEquals(Cleanup.CONFIRMED, session.stop())
                assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                assertEquals(State.STOPPED, session.step().state)
                assertEquals(listOf(Kind.SEND, Kind.RECEIVE, Kind.DETACH), transport.operations)
                assertEquals(1, transport.attaches)
                assertTrue(socket.isClosed)
                session.close()
            }
        }
    }

    @Test fun networkChangeDuringAttachOrExchangeNeverRetriesOrDetachesStale() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                var current = true
                val transport = Fake(attaching = { current = false; true }) { _, _ -> error("stale exchange") }
                assertNull(PersonalVpnRelaySession.start(socket, transport) { current })
                assertTrue(socket.isClosed)
                assertEquals(1, transport.attaches)
            }
        }
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                var current = true
                val transport = Fake { _, _ -> current = false; frame(Kind.DATAGRAM, ByteArray(64)) }
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { current })
                assertEquals(State.STALE, session.step().state)
                assertTrue(socket.isClosed)
                assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                assertEquals(listOf(Kind.RECEIVE), transport.operations)
            }
        }
    }

    @Test fun invalidateDuringBlockingExchangeDropsLateReplyAndClosesImmediately() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                val entered = CountDownLatch(1)
                val release = CountDownLatch(1)
                val worker = Executors.newSingleThreadExecutor()
                val transport = Fake { _, _ ->
                    entered.countDown()
                    check(release.await(5, TimeUnit.SECONDS))
                    frame(Kind.DATAGRAM, ByteArray(64))
                }
                val current = AtomicBoolean(true)
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport, current::get))
                try {
                    val result = worker.submit<PersonalVpnRelaySession.Step> { session.step() }
                    assertTrue(entered.await(5, TimeUnit.SECONDS))
                    current.set(false)
                    session.invalidate()
                    assertTrue(socket.isClosed)
                    release.countDown()
                    assertEquals(State.STALE, result.get(5, TimeUnit.SECONDS).state)
                    assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                    assertEquals(listOf(Kind.RECEIVE), transport.operations)
                } finally {
                    release.countDown()
                    session.close()
                    worker.shutdownNow()
                }
            }
        }
    }

    @Test fun duplexUsesOneRequestAndNeverRetriesAnAmbiguousUpload() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                val operations = mutableListOf<Kind>()
                val transport = object : PersonalVpnRelaySession.Transport {
                    override val duplex = true
                    override fun attach() = true
                    override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? {
                        operations.add(kind)
                        assertEquals(Kind.SEND_RECEIVE, kind)
                        assertEquals(64, payload.size)
                        return if (operations.size == 1) frame(Kind.DROPPED_DATAGRAM, ByteArray(64) { 7 }) else null
                    }
                }
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                session.use {
                    val packet = ByteArray(64)
                    peer.send(DatagramPacket(packet, packet.size, loop, socket.localPort))
                    val step = session.step()
                    assertEquals(State.ACTIVE, step.state)
                    assertEquals(Result.DROPPED, step.upload)
                    assertEquals(Result.FORWARDED, step.download)
                    peer.soTimeout = 2_000
                    val received = DatagramPacket(ByteArray(64), 64)
                    peer.receive(received)
                    assertTrue(received.data.all { it == 7.toByte() })
                    peer.send(DatagramPacket(packet, packet.size, loop, socket.localPort))
                    assertEquals(State.FAILED, session.step().state)
                    assertTrue(socket.isClosed)
                    assertEquals(listOf(Kind.SEND_RECEIVE, Kind.SEND_RECEIVE), operations)
                    assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                }
            }
        }
    }

    @Test fun ambiguousExchangeAndDetachAreNotRetried() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                val transport = Fake { _, _ -> null }
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                assertEquals(State.FAILED, session.step().state)
                assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                assertEquals(listOf(Kind.RECEIVE), transport.operations)
                assertTrue(socket.isClosed)
            }
        }
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                val transport = Fake { _, _ -> null }
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                assertEquals(Cleanup.UNCONFIRMED, session.stop())
                assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                assertEquals(listOf(Kind.DETACH), transport.operations)
                assertTrue(socket.isClosed)
            }
        }
    }

    @Test
    fun malformedAcceptedDetachDoesNotConfirmCleanup() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                val transport = Fake { _, _ -> PersonalVpnRelayFrames.Frame(Kind.ACCEPTED, byteArrayOf(1)) }
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                session.use {
                    assertEquals(Cleanup.UNCONFIRMED, session.stop())
                    assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                    assertEquals(listOf(Kind.DETACH), transport.operations)
                    assertTrue(socket.isClosed)
                }
            }
        }
    }

    @Test
    fun invalidatedDuringDetachCannotConfirmCleanup() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                lateinit var session: PersonalVpnRelaySession
                val transport = Fake { _, _ ->
                    session.invalidate()
                    frame(Kind.ACCEPTED)
                }
                session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                session.use {
                    assertEquals(Cleanup.UNCONFIRMED, session.stop())
                    assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                    assertEquals(listOf(Kind.DETACH), transport.operations)
                    assertTrue(socket.isClosed)
                }
            }
        }
    }

    @Test
    fun transientPhysicalLossDuringExchangePermanentlyRetiresSession() {
        for (operation in listOf(Kind.SEND, Kind.RECEIVE, Kind.SEND_RECEIVE, Kind.BATCH)) {
            udp().use { peer ->
                udp().use { socket ->
                    connect(peer, socket)
                    val operations = mutableListOf<Kind>()
                    var failNextCheck = false
                    var checks = 0
                    val transport = object : PersonalVpnRelaySession.Transport {
                        override val duplex = operation == Kind.SEND_RECEIVE
                        override val batching = operation == Kind.BATCH
                        override fun attach() = true
                        override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? {
                            operations.add(kind)
                            assertEquals(operation, kind)
                            failNextCheck = true
                            return frame(Kind.UNAVAILABLE)
                        }
                    }
                    val session = assertNotNull(
                        PersonalVpnRelaySession.start(socket, transport) {
                            checks++
                            if (failNextCheck) {
                                failNextCheck = false
                                false
                            } else {
                                true
                            }
                        },
                    )
                    session.use {
                        if (operation != Kind.RECEIVE) {
                            val packet = ByteArray(64)
                            peer.send(DatagramPacket(packet, packet.size, loop, socket.localPort))
                        }
                        assertEquals(State.STALE, session.step().state, operation.name)
                        assertTrue(socket.isClosed)
                        val retiredChecks = checks
                        assertEquals(State.STALE, session.step().state)
                        assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                        assertEquals(retiredChecks, checks)
                        assertEquals(listOf(operation), operations)
                    }
                }
            }
        }
    }

    @Test
    fun rejectedInitialAdmissionLeavesSocketWithCaller() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                val transport = Fake { _, _ -> error("stale exchange") }
                assertNull(PersonalVpnRelaySession.start(socket, transport) { false })
                assertFalse(socket.isClosed)
                assertEquals(0, transport.attaches)
                assertTrue(transport.operations.isEmpty())
            }
        }
    }

    @Test
    fun unexpectedTransportFailureRetiresEveryExchangeMode() {
        for (operation in listOf(Kind.SEND, Kind.RECEIVE, Kind.SEND_RECEIVE, Kind.BATCH)) {
            udp().use { peer ->
                udp().use { socket ->
                    connect(peer, socket)
                    val calls = mutableListOf<Kind>()
                    val transport = object : PersonalVpnRelaySession.Transport {
                        override val duplex = operation == Kind.SEND_RECEIVE
                        override val batching = operation == Kind.BATCH
                        override fun attach() = true
                        override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? {
                            calls.add(kind)
                            error("synthetic transport failure")
                        }
                    }
                    val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                    session.use {
                        if (operation != Kind.RECEIVE) {
                            val packet = ByteArray(64)
                            peer.send(DatagramPacket(packet, packet.size, loop, socket.localPort))
                        }
                        assertFailsWith<IllegalStateException> { session.step() }
                        assertEquals(State.FAILED, session.state)
                        assertTrue(socket.isClosed)
                        assertFalse(session.runtimeCurrent())
                        assertEquals(State.FAILED, session.step().state)
                        assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                        assertEquals(listOf(operation), calls)
                    }
                }
            }
        }
    }

    @Test
    fun throwingPhysicalCheckDuringReadyQueryRetiresSession() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                var fail = false
                val transport = Fake { _, _ -> error("stale exchange") }
                val session = assertNotNull(
                    PersonalVpnRelaySession.start(socket, transport) {
                        if (fail) error("synthetic network failure")
                        true
                    },
                )
                session.use {
                    fail = true
                    assertFailsWith<IllegalStateException> { session.runtimeCurrent() }
                    fail = false
                    assertEquals(State.STALE, session.state)
                    assertTrue(socket.isClosed)
                    assertFalse(session.claimRuntime())
                    assertEquals(State.STALE, session.step().state)
                    assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                    assertTrue(transport.operations.isEmpty())
                }
            }
        }
    }

    @Test
    fun throwingPhysicalCheckAfterExchangeRejectsLateReply() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                var fail = false
                val transport = Fake { _, _ ->
                    fail = true
                    frame(Kind.DATAGRAM, ByteArray(64))
                }
                val session = assertNotNull(
                    PersonalVpnRelaySession.start(socket, transport) {
                        if (fail) error("synthetic network failure")
                        true
                    },
                )
                session.use {
                    assertFailsWith<IllegalStateException> { session.step() }
                    fail = false
                    assertTrue(socket.isClosed)
                    assertEquals(State.STALE, session.state)
                    assertEquals(State.STALE, session.step().state)
                    assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                    assertEquals(listOf(Kind.RECEIVE), transport.operations)
                }
            }
        }
    }

    @Test
    fun cancelledWorkerRetiresSessionWithoutClaimingTransportFailure() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                var cancelled = false
                val transport = Fake { _, _ -> error("cancelled exchange") }
                val session = assertNotNull(
                    PersonalVpnRelaySession.startAttached(socket, transport, { true }) {
                        if (cancelled) throw CancellationException("synthetic cancellation")
                    },
                )
                session.use {
                    cancelled = true
                    assertFailsWith<CancellationException> { session.step() }
                    cancelled = false
                    assertTrue(socket.isClosed)
                    assertEquals(State.STALE, session.state)
                    assertEquals(State.STALE, session.step().state)
                    assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                    assertTrue(transport.operations.isEmpty())
                }
            }
        }
    }

    @Test
    fun throwingProtocolCapabilityQueryClosesSessionBeforeExchange() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                val transport = object : PersonalVpnRelaySession.Transport {
                    override val batching: Boolean get() = error("synthetic capability failure")
                    override fun attach() = true
                    override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? =
                        error("unexpected exchange")
                }
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                session.use {
                    assertFailsWith<IllegalStateException> { session.step() }
                    assertEquals(State.FAILED, session.state)
                    assertTrue(socket.isClosed)
                    assertEquals(State.FAILED, session.step().state)
                    assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                }
            }
        }
    }

    @Test
    fun lostGenerationBetweenBatchDeliveriesStopsRemainingPackets() = interruptBatch(false)

    @Test
    fun cancelledWorkerBetweenBatchDeliveriesStopsRemainingPackets() = interruptBatch(true)

    private fun interruptBatch(cancel: Boolean) {
        val current = AtomicBoolean(true)
        val socket = object : DatagramSocket(InetSocketAddress(loop, 0)) {
            var sends = 0
            override fun send(packet: DatagramPacket) {
                super.send(packet)
                sends++
                current.set(false)
            }
        }
        socket.use {
            udp().use { peer ->
                connect(peer, socket)
                val transport = object : PersonalVpnRelaySession.Transport {
                    override val batching = true
                    override fun attach() = true
                    override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame {
                        assertEquals(Kind.BATCH, kind)
                        val reply = PersonalVpnRelayBatch.Reply(0, 0, List(4) { ByteArray(64) })
                        return frame(Kind.BATCH_RESULT, PersonalVpnRelayBatch.reply(reply))
                    }
                }
                val session = assertNotNull(
                    PersonalVpnRelaySession.startAttached(socket, transport, { cancel || current.get() }) {
                        if (cancel && !current.get()) throw CancellationException()
                    },
                )
                if (cancel) {
                    assertFailsWith<CancellationException> { session.step() }
                } else {
                    assertEquals(1, session.step().receivedPackets)
                }
                assertEquals(State.STALE, session.state)
                assertEquals(1, socket.sends)
                assertTrue(socket.isClosed)
                current.set(true)
                assertEquals(State.STALE, session.step().state)
                assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
            }
        }
    }

    @Test
    fun nativeTransportErrorClosesSessionAndIsRethrown() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                val transport = Fake { _, _ -> throw UnsatisfiedLinkError() }
                val session = assertNotNull(PersonalVpnRelaySession.start(socket, transport) { true })
                assertFailsWith<UnsatisfiedLinkError> { session.step() }
                assertEquals(State.FAILED, session.state)
                assertTrue(socket.isClosed)
                assertEquals(Cleanup.ALREADY_CLOSED, session.stop())
                assertEquals(listOf(Kind.RECEIVE), transport.operations)
            }
        }
    }

    @Test
    fun nativeOwnershipErrorRetiresSessionWithoutReportingTransportFailure() {
        udp().use { peer ->
            udp().use { socket ->
                connect(peer, socket)
                var broken = false
                val transport = Fake { _, _ -> broken = true; frame(Kind.DATAGRAM, ByteArray(64)) }
                val session = assertNotNull(
                    PersonalVpnRelaySession.start(socket, transport) {
                        if (broken) throw UnsatisfiedLinkError()
                        true
                    },
                )
                assertFailsWith<UnsatisfiedLinkError> { session.step() }
                assertEquals(State.STALE, session.state)
                assertTrue(socket.isClosed)
                broken = false
                assertFalse(session.runtimeCurrent())
            }
        }
    }
}

package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.engine.SocketProtector
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRelayRuntimeOwnerTest {
    private fun reply(kind: Kind, bytes: ByteArray = ByteArray(0)) =
        assertNotNull(PersonalVpnRelayFrames.decode(PersonalVpnRelayFrames.encode(kind, bytes)))

    @Test fun attachesOnceBeforeNativeCallbackAndPumpsExactPeer() = runBlocking {
        val attaches = AtomicInteger()
        val sent = ConcurrentLinkedQueue<Int>()
        val received = AtomicInteger()
        val detach = AtomicInteger()
        val transport = object : PersonalVpnRelaySession.Transport {
            override fun attach(): Boolean { attaches.incrementAndGet(); return true }
            override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? = when (kind) {
                Kind.SEND -> { sent.add(payload.size); reply(Kind.ACCEPTED) }
                Kind.RECEIVE -> if (sent.isNotEmpty() && received.compareAndSet(0, 1)) {
                    reply(Kind.DATAGRAM, ByteArray(64) { 9 })
                } else {
                    reply(Kind.UNAVAILABLE)
                }
                Kind.DETACH -> { detach.incrementAndGet(); reply(Kind.ACCEPTED) }
                else -> error("unexpected")
            }
        }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
        owner.use {
            val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
                assertFalse(owner.relaySocketBound(peer.localPort))
                assertTrue(owner.claimRuntime())
                assertFalse(owner.claimRuntime())
                val pump = async { owner.pump() }
                try {
                    assertTrue(owner.relaySocketBound(peer.localPort))
                    val bytes = ByteArray(64) { 8 }
                    peer.send(DatagramPacket(bytes, bytes.size, loop, owner.relayPort))
                    withTimeout(3_000) {
                        while (received.get() == 0) delay(10)
                    }
                    peer.soTimeout = 2_000
                    val packet = DatagramPacket(ByteArray(128), 128)
                    peer.receive(packet)
                    assertEquals(64, packet.length)
                    assertEquals(owner.relayPort, packet.port)
                    assertEquals(1, attaches.get())
                    assertEquals(listOf(64), sent.toList())
                    assertTrue(owner.ready())
                    owner.requestStop()
                    assertEquals(PersonalVpnRelaySession.Cleanup.CONFIRMED, withTimeout(3_000) { pump.await() })
                    assertEquals(1, detach.get())
                    assertFalse(owner.current())
                } finally {
                    owner.close()
                    pump.cancel()
                }
            }
        }
    }

    @Test fun refusedAttachNeverCreatesOwner() {
        val transport = object : PersonalVpnRelaySession.Transport {
            override fun attach() = false
            override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? = error("no exchange")
        }
        assertNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
    }

    private class CleanupTransport(private val response: () -> PersonalVpnRelayFrames.Frame?) : PersonalVpnRelaySession.Transport {
        val detaches = AtomicInteger()
        override fun attach() = true
        override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? {
            check(kind == Kind.DETACH && payload.isEmpty())
            detaches.incrementAndGet()
            return response()
        }
    }

    @Test
    fun lostPhysicalGenerationCannotBecomeCurrentAgain() {
        val physical = AtomicBoolean(true)
        val transport = CleanupTransport { error("stale exchange") }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }, physical::get))
        owner.use {
            physical.set(false)
            assertFalse(owner.current())
            physical.set(true)
            assertFalse(owner.current())
            assertFalse(owner.claimRuntime())
            assertFalse(owner.protect(1))
        }
    }

    @Test
    fun synchronousCloseDuringPhysicalCheckRefusesAdmission() {
        var callback: () -> Unit = {}
        val owner = assertNotNull(
            PersonalVpnRelayRuntimeOwner.create(CleanupTransport { error("stale exchange") }, SocketProtector { true }) {
                callback()
                true
            },
        )
        owner.use {
            callback = owner::close
            assertFalse(owner.current())
            assertFalse(owner.claimRuntime())
        }
    }

    @Test
    fun synchronousStopDuringPhysicalCheckRefusesNativeAdmission() {
        var callback: () -> Unit = {}
        val owner = assertNotNull(
            PersonalVpnRelayRuntimeOwner.create(CleanupTransport { error("stale exchange") }, SocketProtector { true }) {
                callback()
                true
            },
        )
        owner.use {
            callback = owner::requestStop
            assertFalse(owner.current())
            assertFalse(owner.claimRuntime())
            assertFalse(owner.protect(1))
        }
    }

    @Test
    fun explicitStopBeforeNativeHandoffDetachesOnlyOnce() = runBlocking {
        val transport = CleanupTransport { reply(Kind.ACCEPTED) }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
        owner.use {
            owner.requestStop()
            assertEquals(PersonalVpnRelaySession.Cleanup.CONFIRMED, owner.pump())
            assertEquals(PersonalVpnRelaySession.Cleanup.ALREADY_CLOSED, owner.pump())
            assertEquals(1, transport.detaches.get())
            assertFalse(owner.current())
        }
    }

    @Test
    fun staleGenerationBeforePumpNeverDetaches() = runBlocking {
        val physical = AtomicBoolean(true)
        val transport = CleanupTransport { error("stale exchange") }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }, physical::get))
        owner.use {
            physical.set(false)
            assertFalse(owner.current())
            physical.set(true)
            owner.requestStop()
            assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
            assertEquals(0, transport.detaches.get())
        }
    }

    @Test
    fun lateAcceptedDetachAfterNetworkLossIsUnconfirmed() = runBlocking {
        val physical = AtomicBoolean(true)
        val transport = CleanupTransport {
            physical.set(false)
            reply(Kind.ACCEPTED)
        }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }, physical::get))
        owner.use {
            owner.requestStop()
            assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
            physical.set(true)
            assertFalse(owner.current())
            assertEquals(1, transport.detaches.get())
        }
    }

    @Test
    fun malformedDetachAcknowledgementIsUnconfirmed() = runBlocking {
        val transport = CleanupTransport { PersonalVpnRelayFrames.Frame(Kind.ACCEPTED, byteArrayOf(1)) }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
        owner.use {
            owner.requestStop()
            assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
            assertEquals(1, transport.detaches.get())
        }
    }

    @Test
    fun closeBeforePumpReleasesReservedPortWithoutDetach() = runBlocking {
        val transport = CleanupTransport { error("closed exchange") }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
        owner.use {
            owner.close()
            val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            DatagramSocket(InetSocketAddress(loop, owner.relayPort)).use {
                assertEquals(owner.relayPort, it.localPort)
            }
            owner.requestStop()
            assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
            assertEquals(0, transport.detaches.get())
        }
    }

    @Test
    fun closeBoundOwnerBeforePumpReleasesPortWithoutDetach() = runBlocking {
        val transport = CleanupTransport { error("closed exchange") }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
        owner.use {
            val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
                assertTrue(owner.claimRuntime())
                assertTrue(owner.relaySocketBound(peer.localPort))
                owner.close()
                assertFalse(owner.ready())
                assertFalse(owner.relaySocketBound(peer.localPort))
                DatagramSocket(InetSocketAddress(loop, owner.relayPort)).use {
                    assertEquals(owner.relayPort, it.localPort)
                }
                assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
                assertEquals(0, transport.detaches.get())
            }
        }
    }

    @Test
    fun closeDuringDetachCannotConfirmRemoteCleanup() = runBlocking {
        lateinit var owner: PersonalVpnRelayRuntimeOwner
        val transport = CleanupTransport {
            owner.close()
            reply(Kind.ACCEPTED)
        }
        owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
        owner.use {
            owner.requestStop()
            assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
            assertEquals(1, transport.detaches.get())
        }
    }

    @Test
    fun ambiguousDetachBeforeHandoffIsNotRetried() = runBlocking {
        val transport = CleanupTransport { null }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
        owner.use {
            owner.requestStop()
            assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
            assertEquals(PersonalVpnRelaySession.Cleanup.ALREADY_CLOSED, owner.pump())
            assertEquals(1, transport.detaches.get())
        }
    }

    @Test
    fun cancelledFirstPumpReleasesReservedPortWithoutRemoteCleanup() = runBlocking {
        for (bind in listOf(false, true)) {
            val transport = CleanupTransport { error("cancelled exchange") }
            val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
            owner.use {
                val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
                DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
                    if (bind) {
                        assertTrue(owner.claimRuntime())
                        assertTrue(owner.relaySocketBound(peer.localPort))
                    }
                    val job = launch(start = CoroutineStart.UNDISPATCHED) {
                        cancel()
                        owner.pump()
                    }
                    job.join()
                    assertTrue(job.isCancelled)
                    assertFalse(owner.current())
                    DatagramSocket(InetSocketAddress(loop, owner.relayPort)).use {
                        assertEquals(owner.relayPort, it.localPort)
                    }
                    assertEquals(PersonalVpnRelaySession.Cleanup.ALREADY_CLOSED, owner.pump())
                    assertEquals(0, transport.detaches.get())
                }
            }
        }
    }

    @Test
    fun duplicatePumpDoesNotRetireFirstOwner() = runBlocking {
        val transport = CleanupTransport { reply(Kind.ACCEPTED) }
        val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) { true })
        owner.use {
            val first = async(start = CoroutineStart.UNDISPATCHED) { owner.pump() }
            try {
                assertEquals(PersonalVpnRelaySession.Cleanup.ALREADY_CLOSED, owner.pump())
                assertTrue(owner.current())
                val duplicate = launch(start = CoroutineStart.UNDISPATCHED) {
                    cancel()
                    owner.pump()
                }
                duplicate.join()
                assertTrue(owner.current())
                owner.requestStop()
                assertEquals(PersonalVpnRelaySession.Cleanup.CONFIRMED, withTimeout(3_000) { first.await() })
                assertEquals(1, transport.detaches.get())
            } finally {
                owner.close()
                first.cancel()
            }
        }
    }

    @Test
    fun cancellationAtExchangeAdmissionOrResponseRetiresPump(): Unit = runBlocking {
        for (mode in listOf(Kind.SEND, Kind.RECEIVE, Kind.SEND_RECEIVE, Kind.BATCH)) {
            for (cancelBefore in listOf(true, false)) {
                val calls = ConcurrentLinkedQueue<Kind>()
                val armed = AtomicBoolean(false)
                lateinit var job: Job
                val transport = object : PersonalVpnRelaySession.Transport {
                    override val batching: Boolean
                        get() {
                            if (cancelBefore) armed.set(true)
                            return mode == Kind.BATCH
                        }
                    override val duplex: Boolean get() = mode == Kind.SEND_RECEIVE
                    override fun attach() = true
                    override fun exchange(kind: Kind, payload: ByteArray): PersonalVpnRelayFrames.Frame? {
                        calls.add(kind)
                        if (!cancelBefore) armed.set(true)
                        return reply(Kind.UNAVAILABLE)
                    }
                }
                val owner = assertNotNull(
                    PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) {
                        if (armed.compareAndSet(true, false)) job.cancel()
                        true
                    },
                )
                owner.use {
                    val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
                    DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
                        assertTrue(owner.claimRuntime())
                        assertTrue(owner.relaySocketBound(peer.localPort))
                        if (mode != Kind.RECEIVE) {
                            val bytes = ByteArray(64)
                            peer.send(DatagramPacket(bytes, bytes.size, loop, owner.relayPort))
                        }
                        job = launch(start = CoroutineStart.LAZY) { owner.pump() }
                        job.start()
                        try {
                            withTimeout(3_000) { job.join() }
                            assertTrue(job.isCancelled)
                            assertFalse(owner.current())
                            assertEquals(if (cancelBefore) emptyList() else listOf(mode), calls.toList())
                            DatagramSocket(InetSocketAddress(loop, owner.relayPort)).use {
                                assertEquals(owner.relayPort, it.localPort)
                            }
                        } finally {
                            job.cancel()
                        }
                    }
                }
            }
        }
    }

    @Test
    fun cancellationDuringDetachResponseCheckCannotConfirmCleanup(): Unit = runBlocking {
        val armed = AtomicBoolean(false)
        lateinit var job: Job
        val transport = CleanupTransport {
            armed.set(true)
            reply(Kind.ACCEPTED)
        }
        val owner = assertNotNull(
            PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) {
                if (armed.compareAndSet(true, false)) job.cancel()
                true
            },
        )
        owner.use {
            owner.requestStop()
            job = launch(start = CoroutineStart.LAZY) {
                owner.pump()
                error("cancelled cleanup returned normally")
            }
            job.start()
            withTimeout(3_000) { job.join() }
            assertTrue(job.isCancelled)
            assertFalse(owner.current())
            assertEquals(1, transport.detaches.get())
        }
    }

    @Test
    fun observedNetworkLossBeforePumpReleasesReservationImmediately() = runBlocking {
        for (bind in listOf(false, true)) {
            val physical = AtomicBoolean(true)
            val transport = CleanupTransport { error("stale exchange") }
            val owner = assertNotNull(PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }, physical::get))
            owner.use {
                val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
                DatagramSocket(InetSocketAddress(loop, 0)).use { peer ->
                    if (bind) {
                        assertTrue(owner.claimRuntime())
                        assertTrue(owner.relaySocketBound(peer.localPort))
                    }
                    physical.set(false)
                    assertFalse(owner.current())
                    physical.set(true)
                    assertFalse(owner.current())
                    assertFalse(owner.protect(42))
                    DatagramSocket(InetSocketAddress(loop, owner.relayPort)).use {
                        assertEquals(owner.relayPort, it.localPort)
                    }
                    assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
                    assertEquals(0, transport.detaches.get())
                }
            }
        }
    }

    @Test
    fun throwingPhysicalCheckBeforePumpReleasesReservationImmediately() = runBlocking {
        var fail = false
        val transport = CleanupTransport { error("stale exchange") }
        val owner = assertNotNull(
            PersonalVpnRelayRuntimeOwner.create(transport, SocketProtector { true }) {
                if (fail) error("synthetic network failure")
                true
            },
        )
        owner.use {
            fail = true
            assertFailsWith<IllegalStateException> { owner.isReady() }
            fail = false
            assertFalse(owner.current())
            assertFalse(owner.claimRuntime())
            val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            DatagramSocket(InetSocketAddress(loop, owner.relayPort)).use {
                assertEquals(owner.relayPort, it.localPort)
            }
            assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
            assertEquals(0, transport.detaches.get())
        }
    }

    @Test
    fun failedNativeCallbackReleasesReservedPortAndRetiresAttempt() = runBlocking {
        for (duringProtection in listOf(false, true)) {
            var broken = false
            val transport = CleanupTransport { error("stale exchange") }
            val protection = SocketProtector { throw UnsatisfiedLinkError() }
            val owner = assertNotNull(
                PersonalVpnRelayRuntimeOwner.create(transport, protection) {
                    if (broken && !duringProtection) throw UnsatisfiedLinkError()
                    true
                },
            )
            owner.use {
                broken = true
                assertFailsWith<UnsatisfiedLinkError> { owner.protect(7) }
                broken = false
                assertFalse(owner.current())
                assertFalse(owner.claimRuntime())
                val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
                DatagramSocket(InetSocketAddress(loop, owner.relayPort)).use {
                    assertEquals(owner.relayPort, it.localPort)
                }
                assertEquals(PersonalVpnRelaySession.Cleanup.UNCONFIRMED, owner.pump())
                assertEquals(0, transport.detaches.get())
            }
        }
    }
}

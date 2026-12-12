package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.diagnostics.Secret
import java.io.IOException
import java.net.InetAddress
import java.net.Socket
import java.net.SocketAddress
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRelayPersistentLifecycleTest {
    private val address = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private val token = Secret("A".repeat(42) + "E")

    private fun transport(
        current: () -> Boolean = { true },
        resolve: (String) -> InetAddress = { address },
        socket: () -> Socket,
    ): PersonalVpnRelayPersistent = assertNotNull(
        PersonalVpnRelayPersistent.createBound("https://relay.example.test", token, resolve, socket, current),
    )

    @Test
    fun completedDeadlineCannotExpire() {
        val deadline = PersonalVpnRelayOperationDeadline()
        assertTrue(deadline.pending)
        assertTrue(deadline.complete())
        assertFalse(deadline.pending)
        assertFalse(deadline.expire())
        assertFalse(deadline.complete())
    }

    @Test
    fun expiredDeadlineCannotComplete() {
        val deadline = PersonalVpnRelayOperationDeadline()
        assertTrue(deadline.expire())
        assertFalse(deadline.pending)
        assertFalse(deadline.complete())
        assertFalse(deadline.expire())
    }

    @Test
    fun previousDeadlineCannotRetireNextOperation() {
        val first = PersonalVpnRelayOperationDeadline()
        val second = PersonalVpnRelayOperationDeadline()
        assertTrue(first.complete())
        assertFalse(first.expire())
        assertTrue(second.pending)
        assertTrue(second.complete())
    }

    @Test
    fun deadlineCompletionAndExpiryHaveExactlyOneWinner() {
        val executor = Executors.newFixedThreadPool(2)
        try {
            repeat(32) {
                val deadline = PersonalVpnRelayOperationDeadline()
                val start = CountDownLatch(1)
                val complete = executor.submit<Boolean> {
                    check(start.await(5, TimeUnit.SECONDS))
                    deadline.complete()
                }
                val expire = executor.submit<Boolean> {
                    check(start.await(5, TimeUnit.SECONDS))
                    deadline.expire()
                }
                start.countDown()
                assertTrue(complete.get(5, TimeUnit.SECONDS) xor expire.get(5, TimeUnit.SECONDS))
                assertFalse(deadline.pending)
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun closeDuringSocketAcquisitionClosesLateSocket() {
        val socket = Socket()
        lateinit var relay: PersonalVpnRelayPersistent
        relay = transport {
            relay.close()
            socket
        }
        relay.use {
            assertFalse(relay.attach())
            assertTrue(socket.isClosed)
            assertFalse(relay.attach())
        }
    }

    @Test
    fun observedNetworkLossBeforeAttachIsPermanent() {
        var current = true
        var resolutions = 0
        val relay = transport(current = { current }, resolve = { resolutions++; address }) { error("unexpected socket") }
        relay.use {
            current = false
            assertFalse(relay.attach())
            current = true
            assertFalse(relay.attach())
            assertEquals(0, resolutions)
        }
    }

    @Test
    fun networkLossDuringDnsDoesNotAcquireSocketOrRetry() {
        var current = true
        var resolutions = 0
        val relay = transport(current = { current }, resolve = {
            resolutions++
            current = false
            address
        }) { error("unexpected socket") }
        relay.use {
            assertFalse(relay.attach())
            current = true
            assertFalse(relay.attach())
            assertEquals(1, resolutions)
        }
    }

    @Test
    fun failedConnectClosesSocketAndNeverRetries() {
        var attempts = 0
        val socket = object : Socket() {
            override fun connect(endpoint: SocketAddress?, timeout: Int) {
                attempts++
                throw IOException("connect failed")
            }
        }
        transport { socket }.use { relay ->
            assertFalse(relay.attach())
            assertTrue(socket.isClosed)
            assertFalse(relay.attach())
            assertNull(relay.exchange(Kind.RECEIVE, ByteArray(0)))
            assertEquals(1, attempts)
        }
    }

    @Test
    fun unexpectedConnectFailureAlsoRetiresSocket() {
        val socket = object : Socket() {
            override fun connect(endpoint: SocketAddress?, timeout: Int) {
                error("unexpected connect failure")
            }
        }
        transport { socket }.use { relay ->
            assertFailsWith<IllegalStateException> { relay.attach() }
            assertTrue(socket.isClosed)
            assertFalse(relay.attach())
        }
    }

    @Test
    fun lossDuringConnectDoesNotEnterTls() {
        var current = true
        val socket = object : Socket() {
            override fun connect(endpoint: SocketAddress?, timeout: Int) {
                current = false
            }
        }
        transport(current = { current }) { socket }.use { relay ->
            assertFalse(relay.attach())
            assertTrue(socket.isClosed)
            current = true
            assertFalse(relay.attach())
        }
    }

    @Test
    fun throwingPhysicalPredicateBeforeAttachPermanentlyRetiresTransport() {
        var fail = false
        var checks = 0
        val relay = transport(
            current = {
                checks++
                if (fail) error("network check failed")
                true
            },
            resolve = { error("unexpected DNS") },
        ) { error("unexpected socket") }
        relay.use {
            fail = true
            assertFailsWith<IllegalStateException> { relay.attach() }
            val before = checks
            fail = false
            assertFalse(relay.attach())
            assertNull(relay.exchange(Kind.RECEIVE, ByteArray(0)))
            assertEquals(before, checks)
        }
    }

    @Test
    fun throwingPhysicalPredicateBeforeExchangeCannotReviveTransport() {
        var fail = false
        var resolutions = 0
        val relay = transport(
            current = {
                if (fail) error("network check failed")
                true
            },
            resolve = { resolutions++; address },
        ) { error("unexpected socket") }
        relay.use {
            fail = true
            assertFailsWith<IllegalStateException> { relay.exchange(Kind.RECEIVE, ByteArray(0)) }
            fail = false
            assertFalse(relay.attach())
            assertEquals(0, resolutions)
        }
    }

    @Test
    fun throwingPhysicalPredicateAfterSocketAcquisitionClosesExactSocket() {
        var fail = false
        var attempts = 0
        val socket = Socket()
        val relay = transport(
            current = {
                if (fail) error("network check failed")
                true
            },
        ) {
            attempts++
            fail = true
            socket
        }
        relay.use {
            assertFailsWith<IllegalStateException> { relay.attach() }
            assertTrue(socket.isClosed)
            fail = false
            assertFalse(relay.attach())
            assertNull(relay.exchange(Kind.RECEIVE, ByteArray(0)))
            assertEquals(1, attempts)
        }
    }
}

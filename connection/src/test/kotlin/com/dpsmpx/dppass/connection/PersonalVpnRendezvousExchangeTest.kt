package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnRendezvousExchangeTest {
    private val clock = ManualClock()
    private val manager = PersonalVpnManagement(store(31))
    private val pairs = PersonalVpnClientPairStore(store(32))
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val roster = assertNotNull(manager.initialize().valueOrNull())
    private val old = PersonalVpnClientConfig.Assignment(
        roster.serverPublicKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1",
    )
    private val next = old.copy(endpoint = "8.8.8.8", port = 51821)
    private val exchange = PersonalVpnRendezvousExchange(pairs, clock)

    private fun store(seed: Byte) =
        EncryptingBlobStore(InMemoryBlobStore(), KeyProvider { Outcome.Success(ByteArray(32) { seed }) })

    private fun pair() {
        assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        assertTrue(pairs.pair(client, old, old.serverId).isSuccess)
    }

    private fun answer(wire: ByteArray) =
        manager.answerRendezvous(wire, next.endpoint, next.port, next.dnsIpv4)

    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "обмен не подтверждён")

    @Test fun noPairMeansNoTransportInvocation() {
        var calls = 0
        assertFalse(exchange.refresh { calls++; refused() }.isSuccess)
        assertEquals(0, calls)
    }

    @Test fun loopbackExchangeUpdatesOnlyEndpointAndRejectsRevokedPeer() {
        pair()
        val updated = assertNotNull(loopback(::answer).valueOrNull())
        assertEquals(next, updated.assignment)
        assertEquals(client.publicKey, updated.identity.publicKey)
        assertTrue(manager.revoke(client.publicKey).isSuccess)
        assertFalse(loopback(::answer).isSuccess)
        assertEquals(next, pairs.load().valueOrNull()?.assignment)
    }

    @Test fun corruptedOversizedExpiredOrUnavailableResponseDoesNotChangePair() {
        pair()
        assertFalse(
            loopback { wire ->
                val response = assertNotNull(answer(wire).valueOrNull())
                Outcome.Success(response.apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() })
            }.isSuccess,
        )
        assertFalse(exchange.refresh { Outcome.Success(ByteArray(PersonalVpnRendezvous.MAX_RESPONSE + 1)) }.isSuccess)
        assertFalse(exchange.refresh { refused() }.isSuccess)
        assertFalse(
            exchange.refresh { wire ->
                val response = answer(wire)
                clock.advance(PersonalVpnRendezvous.LIFETIME_MS)
                response
            }.isSuccess,
        )
        assertEquals(old, pairs.load().valueOrNull()?.assignment)
    }

    @Test fun concurrentPairChangeRejectsOldResponse() {
        pair()
        val replacement = old.copy(endpoint = "9.9.9.9")
        assertFalse(
            exchange.refresh { wire ->
                val response = answer(wire)
                assertTrue(pairs.forget(client.publicKey, old.serverId).isSuccess)
                assertTrue(pairs.pair(client, replacement, replacement.serverId).isSuccess)
                response
            }.isSuccess,
        )
        assertEquals(replacement, pairs.load().valueOrNull()?.assignment)
    }

    /**
     * Только тестовая framing-схема, не публичный сетевой протокол.
     * Два конца реального TCP-сокета, только loopback, одна операция,
     * ограниченные размеры и тайм-ауты; ключи остаются у сторон.
     */
    private fun loopback(
        handler: (ByteArray) -> Outcome<ByteArray>,
    ): Outcome<PersonalVpnClientPairStore.Pairing> {
        val loop = InetAddress.getLoopbackAddress()
        val executor = Executors.newSingleThreadExecutor()
        try {
            ServerSocket(0, 1, loop).use { listener ->
                listener.soTimeout = 5_000
                val server = executor.submit {
                    listener.accept().use { socket ->
                        socket.soTimeout = 5_000
                        val input = DataInputStream(socket.getInputStream())
                        val output = DataOutputStream(socket.getOutputStream())
                        val size = input.readInt()
                        require(size == PersonalVpnRendezvous.REQUEST_BYTES)
                        val wire = ByteArray(size).also(input::readFully)
                        val reply = handler(wire).valueOrNull()
                        output.writeInt(reply?.size ?: 0)
                        if (reply != null) {
                            require(reply.size in 30..PersonalVpnRendezvous.MAX_RESPONSE)
                            output.write(reply)
                        }
                        output.flush()
                    }
                }
                val result = exchange.refresh { wire ->
                    try {
                        Socket().use { socket ->
                            socket.connect(InetSocketAddress(loop, listener.localPort), 5_000)
                            socket.soTimeout = 5_000
                            val output = DataOutputStream(socket.getOutputStream())
                            output.writeInt(wire.size)
                            output.write(wire)
                            output.flush()
                            val input = DataInputStream(socket.getInputStream())
                            val size = input.readInt()
                            if (size !in 30..PersonalVpnRendezvous.MAX_RESPONSE) {
                                refused()
                            } else {
                                Outcome.Success(ByteArray(size).also(input::readFully))
                            }
                        }
                    } catch (_: IOException) {
                        refused()
                    }
                }
                server.get(6, TimeUnit.SECONDS)
                return result
            }
        } finally {
            executor.shutdownNow()
        }
    }
}

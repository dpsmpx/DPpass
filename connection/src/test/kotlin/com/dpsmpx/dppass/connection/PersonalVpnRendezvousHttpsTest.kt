package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRendezvousHttpsTest {
    private val clock = ManualClock()
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val assignment = PersonalVpnClientConfig.Assignment(
        server.publicKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1",
    )
    private val endpoint = "https://rendezvous.example.test/v1/exchange"
    private val credential = token(7)

    private fun token(seed: Byte) = Secret(Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(32) { seed }))
    private fun begin() = assertNotNull(PersonalVpnRendezvous.begin(client, assignment, assignment.serverId, clock).valueOrNull())
    private fun answer(wire: ByteArray) = assertNotNull(PersonalVpnRendezvous.answer(server, assignment, wire).valueOrNull())

    @Test fun explicitHttpsEndpointAndCanonicalCredential() {
        assertTrue(PersonalVpnRendezvousHttps.create(endpoint, credential).isSuccess)
        for (invalid in listOf(
            "http://rendezvous.example.test/v1/exchange",
            "https://user@rendezvous.example.test/v1/exchange",
            "$endpoint?token=bad", "$endpoint#fragment",
            "https://rendezvous.example.test/other", "https:///v1/exchange",
        )) {
            assertFalse(PersonalVpnRendezvousHttps.create(invalid, credential).isSuccess)
        }
        assertFalse(PersonalVpnRendezvousHttps.create(endpoint, Secret("bad token")).isSuccess)
        assertFalse(PersonalVpnRendezvousHttps.create(endpoint, token(0)).isSuccess)
    }

    @Test fun sendsOpaquePostAndDoesNotFollowRedirects() {
        val request = begin()
        val response = answer(request.wire())
        val c = Fake(200, response)
        val transport = PersonalVpnRendezvousHttps(endpoint, credential, clock) { c }
        val result = assertNotNull(transport.exchange(request.wire()).valueOrNull())
        assertContentEquals(response, result)
        assertTrue(request.complete(result).isSuccess)
        assertEquals("POST", c.requestMethod)
        assertEquals("Bearer ${credential.reveal()}", c.sent["Authorization"])
        assertContentEquals(request.wire(), c.written.toByteArray())
        assertFalse(c.instanceFollowRedirects)
        assertFalse(c.useCaches)
        assertTrue(c.closed)

        var calls = 0
        val redirect = Fake(307, response, mapOf("Location" to "https://other.example.test/v1/exchange"))
        assertFalse(PersonalVpnRendezvousHttps(endpoint, credential, clock) { calls++; redirect }.exchange(begin().wire()).isSuccess)
        assertEquals(1, calls)
        assertFalse(redirect.readBody)
        assertTrue(redirect.closed)
    }

    @Test fun invalidStatusTypeEncodingLengthAndDeadlineAreRefused() {
        val wire = begin().wire()
        val response = answer(wire)
        val type = PersonalVpnRendezvousHttps.MEDIA_TYPE
        for (c in listOf(
            Fake(401, response),
            Fake(206, response),
            Fake(200, response, mapOf("Content-Type" to "text/html")),
            Fake(200, response, mapOf("Content-Type" to type, "Content-Range" to "bytes 0-5/100")),
            Fake(200, response, mapOf("Content-Type" to type, "Content-Encoding" to "gzip")),
            Fake(200, response, mapOf("Content-Type" to type, "Content-Length" to "999999")),
            Fake(200, response, mapOf("Content-Type" to type, "Content-Length" to "30")),
            Fake(200, ByteArray(PersonalVpnRendezvous.MAX_RESPONSE + 1)),
            Fake(200, ByteArray(29)),
        )) {
            assertFalse(PersonalVpnRendezvousHttps(endpoint, credential, clock) { c }.exchange(wire).isSuccess)
            assertTrue(c.closed)
        }
        val slow = object : Fake(200, response) {
            override fun getInputStream(): InputStream {
                clock.advance(15_000)
                return super.getInputStream()
            }
        }
        assertFalse(PersonalVpnRendezvousHttps(endpoint, credential, clock) { slow }.exchange(wire).isSuccess)
        assertTrue(slow.closed)
    }

    @Test fun ownerCapabilityIsRequiredAndScopedToDelivery() {
        val mailbox = PersonalVpnRendezvousMailbox(clock)
        val request = begin()
        val ticket = assertNotNull(mailbox.submit(request.wire()))
        val ownerToken = token(8)
        val owner = assertNotNull(PersonalVpnRendezvousOwner.create(server.publicKey, ownerToken, mailbox).valueOrNull())
        assertNull(owner.poll(Secret(server.publicKey)))
        assertNull(owner.poll(credential))
        val delivery = assertNotNull(owner.poll(ownerToken))
        assertContentEquals(request.wire(), delivery.wire())
        delivery.wire().fill(0)
        assertContentEquals(request.wire(), delivery.wire())
        val reply = answer(delivery.wire())
        assertFalse(owner.respond(credential, delivery, reply))
        val other = assertNotNull(PersonalVpnRendezvousOwner.create(server.publicKey, token(9), mailbox).valueOrNull())
        assertFalse(other.respond(token(9), delivery, reply))
        assertTrue(owner.respond(ownerToken, delivery, reply))
        assertFalse(owner.respond(ownerToken, delivery, reply))
        assertTrue(request.complete(assertNotNull(mailbox.receive(ticket))).isSuccess)
    }

    private fun guardedPost(
        current: () -> Boolean = { true },
        allowEmpty: Boolean = false,
        open: () -> HttpURLConnection,
    ): PersonalVpnRendezvousBrokerApi.Reply =
        rendezvousPost(URL(endpoint), credential, byteArrayOf(1), 1, 4, allowEmpty, clock, current) { open() }

    @Test
    fun staleGenerationDoesNotOpenHttpConnection() {
        assertEquals(0, guardedPost(current = { false }) { error("stale open") }.status)
    }

    @Test
    fun networkLossDuringOpenClosesConnectionBeforeWrite() {
        var current = true
        val c = Fake(200, byteArrayOf(1))
        val reply = guardedPost(current = { current }) {
            current = false
            c
        }
        assertEquals(0, reply.status)
        assertTrue(c.closed)
        assertEquals(0, c.written.size())
    }

    @Test
    fun openConsumesSameDeadlineAsHttpExchange() {
        val c = Fake(200, byteArrayOf(1))
        val reply = guardedPost {
            clock.advance(15_000)
            c
        }
        assertEquals(0, reply.status)
        assertTrue(c.closed)
        assertEquals(0, c.written.size())
    }

    @Test
    fun lossDuringRequestSetupPreventsBodyWrite() {
        var current = true
        val c = object : Fake(200, byteArrayOf(1)) {
            override fun setRequestProperty(key: String, value: String) {
                super.setRequestProperty(key, value)
                current = false
            }
        }
        assertEquals(0, guardedPost(current = { current }) { c }.status)
        assertTrue(c.closed)
        assertEquals(0, c.written.size())
    }

    @Test
    fun lossWhileOpeningOutputStreamPreventsBodyWrite() {
        var current = true
        val c = object : Fake(200, byteArrayOf(1)) {
            override fun getOutputStream(): ByteArrayOutputStream {
                current = false
                return super.getOutputStream()
            }
        }
        assertEquals(0, guardedPost(current = { current }) { c }.status)
        assertTrue(c.closed)
        assertEquals(0, c.written.size())
    }

    @Test
    fun lossWhileReadingStatusRejectsReplyWithoutReadingBody() {
        var current = true
        val c = object : Fake(200, byteArrayOf(1)) {
            override fun getResponseCode(): Int {
                current = false
                return super.getResponseCode()
            }
        }
        assertEquals(0, guardedPost(current = { current }) { c }.status)
        assertFalse(c.readBody)
        assertTrue(c.closed)
        assertEquals(1, c.written.size())
    }

    @Test
    fun lateEmptyResponseCannotConfirmOperation() {
        val c = object : Fake(204, ByteArray(0)) {
            override fun getHeaderField(name: String): String? {
                if (name == "Content-Length") clock.advance(15_000)
                return super.getHeaderField(name)
            }
        }
        assertEquals(0, guardedPost(allowEmpty = true) { c }.status)
        assertTrue(c.closed)
        assertFalse(c.readBody)
    }

    @Test
    fun lossDuringEmptyResponseHeadersCannotConfirmOperation() {
        var current = true
        val c = object : Fake(204, ByteArray(0)) {
            override fun getHeaderField(name: String): String? {
                if (name == "Content-Length") current = false
                return super.getHeaderField(name)
            }
        }
        assertEquals(0, guardedPost(current = { current }, allowEmpty = true) { c }.status)
        assertTrue(c.closed)
    }

    @Test
    fun lossDuringInputAcquisitionDiscardsResponse() {
        var current = true
        val c = object : Fake(200, byteArrayOf(1)) {
            override fun getInputStream(): InputStream {
                current = false
                return super.getInputStream()
            }
        }
        val reply = guardedPost(current = { current }) { c }
        assertEquals(0, reply.status)
        assertTrue(reply.body().isEmpty())
        assertTrue(c.closed)
    }

    @Test
    fun guardedValidResponsesRemainSupported() {
        val body = Fake(200, byteArrayOf(1, 2))
        val reply = guardedPost { body }
        assertEquals(200, reply.status)
        assertContentEquals(byteArrayOf(1, 2), reply.body())
        assertTrue(body.closed)
        val empty = Fake(204, ByteArray(0))
        assertEquals(204, guardedPost(allowEmpty = true) { empty }.status)
        assertTrue(empty.closed)
        assertFalse(empty.readBody)
    }

    private open class Fake(
        private val status: Int,
        private val body: ByteArray,
        private val headers: Map<String, String> = mapOf("Content-Type" to PersonalVpnRendezvousHttps.MEDIA_TYPE),
    ) : HttpURLConnection(URL("https://rendezvous.example.test/v1/exchange")) {
        val sent = mutableMapOf<String, String>()
        val written = ByteArrayOutputStream()
        var closed = false
        var readBody = false

        override fun setRequestProperty(key: String, value: String) { sent[key] = value }
        override fun getResponseCode(): Int = status
        override fun getHeaderField(name: String): String? = headers[name]
        override fun getOutputStream() = written
        override fun getInputStream(): InputStream {
            readBody = true
            return ByteArrayInputStream(body)
        }
        override fun connect() = Unit
        override fun disconnect() { closed = true }
        override fun usingProxy() = false
    }
}

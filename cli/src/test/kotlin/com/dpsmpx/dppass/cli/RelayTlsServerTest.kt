package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnRelay
import com.dpsmpx.dppass.connection.PersonalVpnRelayApi
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.connection.PersonalVpnRelayHttps
import com.dpsmpx.dppass.connection.PersonalVpnRelayRecoveryHttps
import com.dpsmpx.dppass.connection.PersonalVpnRelaySession
import com.dpsmpx.dppass.connection.PersonalVpnServerRelay
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Secret
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.ByteArrayInputStream
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketException
import java.nio.file.Files
import java.security.KeyStore
import java.util.Base64
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RelayTlsServerTest {
    private val token = "A".repeat(42) + "E"
    private fun key(n: Int) = Base64.getEncoder().encodeToString(ByteArray(32) { n.toByte() })
    private fun head(extra: String = "", length: String = "1") =
        "POST /v1/relay/attach HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer $token\r\n" +
            "Content-Type: application/octet-stream\r\nContent-Length: $length\r\n$extra\r\n"

    @Test fun parserRejectsAmbiguousAndOverlongHeaders() {
        fun parse(wire: String) = readRelayRequest(ByteArrayInputStream(wire.encodeToByteArray()))
        assertEquals(1, assertNotNull(parse(head())).length)
        for (extra in listOf(
            "Content-Length: 1\r\n", "Authorization: Bearer $token\r\n", "Host: x\r\n",
            "Transfer-Encoding: chunked\r\n", "Expect: 100-continue\r\n", "Upgrade: websocket\r\n",
            " folded: x\r\n", "X: " + "x".repeat(8192) + "\r\n",
        )) {
            assertNull(parse(head(extra)))
        }
        for (length in listOf("0", "+1", "01", "2053", "999999999")) assertNull(parse(head(length = length)))
        assertNull(parse(head().replace("\r\n", "\n")))
        assertNull(parse(head().replace("HTTP/1.1", "HTTP/1.0")))
    }

    @Test fun actualCliTlsListenerTransfersMaximumFrameAndRevokes() = tls { serverContext, clientContext ->
        PersonalVpnRelay().use { relay ->
            val pair = assertNotNull(relay.provision(key(1), key(2)))
            RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay)).use { server ->
                val origin = "https://127.0.0.1:${server.port}"
                fun transport(secret: Secret) = assertNotNull(
                    PersonalVpnRelayHttps.createBound(origin, secret) {
                        (it.openConnection() as HttpsURLConnection).apply { sslSocketFactory = clientContext.socketFactory }
                    },
                )
                val client = transport(pair.clientCapability)
                val peer = transport(pair.serverCapability)
                assertFalse(transport(Secret(token)).attach())
                assertTrue(client.attach())
                assertTrue(peer.attach())
                assertFalse(client.attach())
                val bytes = ByteArray(2048) { it.toByte() }
                assertEquals(Kind.ACCEPTED, client.exchange(Kind.SEND, bytes)?.kind)
                assertContentEquals(bytes, peer.exchange(Kind.RECEIVE)?.payload)
                assertEquals(Kind.ACCEPTED, peer.exchange(Kind.SEND, bytes)?.kind)
                assertContentEquals(bytes, client.exchange(Kind.RECEIVE)?.payload)
                assertTrue(relay.revoke(pair.pair))
                assertNull(client.exchange(Kind.RECEIVE))
            }
        }
    }

    @Test fun explicitOwnedInterfaceBindUsesSameTlsAuthorization() = tls { serverContext, clientContext ->
        val address = java.net.NetworkInterface.getNetworkInterfaces().toList()
            .filter { it.isUp }.flatMap { it.inetAddresses.toList() }
            .firstOrNull { RelayListenAddress.parse(it.hostAddress) == it }
        assumeTrue(address != null, "requires an active non-loopback IPv4")
        val bind = checkNotNull(address)
        PersonalVpnRelay().use { relay ->
            val pair = assertNotNull(relay.provision(key(1), key(2)))
            RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay), bindAddress = bind).use { server ->
                // The fixture certificate only covers 127.0.0.1; verify
                // normal hostname checks reject the external address.
                val origin = "https://${bind.hostAddress}:${server.port}"
                val transport = assertNotNull(
                    PersonalVpnRelayHttps.createBound(origin, pair.clientCapability) {
                        (it.openConnection() as HttpsURLConnection).apply { sslSocketFactory = clientContext.socketFactory }
                    },
                )
                assertFalse(transport.attach())
                assertEquals(PersonalVpnRelay.Admission.WAITING, relay.status(pair.pair)?.client)
            }
        }
    }

    @Test fun remoteProbeAuthenticatesWithoutConsumingInitialAttach() = tls { serverContext, clientContext ->
        val clock = ManualClock()
        PersonalVpnRelay(clock).use { relay ->
            val p = assertNotNull(relay.provision(key(1), key(2), recoverable = true))
            RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay)).use { server ->
                val origin = "https://127.0.0.1:${server.port}"
                fun open(url: java.net.URL) = (url.openConnection() as HttpsURLConnection).apply {
                    sslSocketFactory = clientContext.socketFactory
                }
                val probe = assertNotNull(com.dpsmpx.dppass.connection.PersonalVpnRelayProbe.createBound(origin, p.clientCapability, ::open))
                val waiting = assertNotNull(probe.check())
                assertFalse(waiting.attached)
                assertFalse(waiting.peerAttached)
                assertTrue(waiting.elapsedMillis >= 0)
                assertNull(probe.check())
                assertTrue(assertNotNull(PersonalVpnRelayHttps.createBound(origin, p.clientCapability, ::open)).attach())
                assertTrue(assertNotNull(PersonalVpnRelayHttps.createBound(origin, p.serverCapability, ::open)).attach())
                clock.advance(PersonalVpnRelay.PROBE_INTERVAL_MS)
                val attached = assertNotNull(probe.check())
                assertTrue(attached.attached && attached.peerAttached)
                assertNull(probe.check { false })
                assertTrue(relay.revoke(p.pair))
                assertNull(probe.check())
            }
        }
    }

    @Test fun stalledHandshakeAndBodyAreRetired() = tls { serverContext, clientContext ->
        PersonalVpnRelay().use { relay ->
            RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay), 2_000).use { server ->
                // TCP peer never sends a TLS ClientHello.
                Socket("127.0.0.1", server.port).use { raw ->
                    raw.soTimeout = 5_000
                    assertEquals(-1, raw.inputStream.read())
                }
                // A valid TLS session sends a partial HTTP body, then stalls.
                (clientContext.socketFactory.createSocket("127.0.0.1", server.port) as SSLSocket).use { socket ->
                    socket.soTimeout = 5_000
                    socket.startHandshake()
                    socket.outputStream.write(head().encodeToByteArray())
                    socket.outputStream.flush()
                    val retired = try { socket.inputStream.read() == -1 } catch (_: SocketException) { true }
                    assertTrue(retired)
                }
                // The listener still accepts an independent new connection.
                val pair = assertNotNull(relay.provision(key(1), key(2)))
                val origin = "https://127.0.0.1:${server.port}"
                val transport = assertNotNull(
                    PersonalVpnRelayHttps.createBound(origin, pair.clientCapability) {
                        (it.openConnection() as HttpsURLConnection).apply { sslSocketFactory = clientContext.socketFactory }
                    },
                )
                assertTrue(transport.attach())
            }
        }
    }

    @Test fun nativeWireGuardPayloadThroughActualCliListener() = nativeFixture(false)

    @Test fun nativeWireGuardPayloadThroughPersistentCliListener() = nativeFixture(true)

    private fun nativeFixture(persistent: Boolean) {
        val binary = System.getenv("DPPASS_RELAY_FIXTURE_BINARY")
        assumeTrue(binary != null, "native fixture built explicitly by Linux CI")
        tls { serverContext, clientContext ->
            val relay = PersonalVpnRelay()
            RelayOperator(relay).use { operator ->
                RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay)).use { listener ->
                    val origin = "https://127.0.0.1:${listener.port}"
                    val persistentOwners = ArrayList<RelayPersistentTransport>()
                    fun transport(secret: Secret): PersonalVpnRelaySession.Transport {
                        if (persistent) return RelayPersistentTransport(listener.port, secret, clientContext).also { persistentOwners.add(it) }
                        val https = assertNotNull(
                            PersonalVpnRelayHttps.createBound(origin, secret) {
                                (it.openConnection() as HttpsURLConnection).apply { sslSocketFactory = clientContext.socketFactory }
                            },
                        )
                        return object : PersonalVpnRelaySession.Transport {
                            override val duplex = true
                            override fun attach() = https.attach()
                            override fun exchange(kind: Kind, payload: ByteArray) = https.exchange(kind, payload)
                        }
                    }
                    val child = ProcessBuilder(checkNotNull(binary), "-test.run=^TestPersonalVpnRelayExternalFixture$", "-test.timeout=50s")
                        .apply {
                            environment()["DPPASS_RELAY_FIXTURE_CHILD"] = "1"
                            redirectError(ProcessBuilder.Redirect.INHERIT)
                        }.start()
                    val reader = Executors.newSingleThreadExecutor()
                    val output = child.inputStream.bufferedReader()
                    try {
                        val ready = assertNotNull(reader.submit(Callable { output.readLine() }).get(15, TimeUnit.SECONDS)).split(" ")
                        assertEquals(5, ready.size)
                        assertEquals("READY", ready[0])
                        val cp = ready[1].toInt()
                        val sp = ready[2].toInt()
                        assertTrue(cp in 1024..65535 && sp in 1024..65535 && cp != sp)
                        val (id, pair) = assertNotNull(operator.issue(ready[4], ready[3]))
                        val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
                        DatagramSocket(InetSocketAddress(loop, 0)).use { clientSocket ->
                            clientSocket.connect(loop, cp)
                            val client = assertNotNull(PersonalVpnRelaySession.start(clientSocket, transport(pair.clientCapability)) { true })
                            client.use {
                                val server = assertNotNull(PersonalVpnServerRelay.open(sp, transport(pair.serverCapability)) { true })
                                server.use {
                                    val payload = reader.submit(
                                        Callable {
                                            val lines = mutableListOf<String>()
                                            while (true) {
                                                val line = assertNotNull(output.readLine(), "missing PAYLOAD_OK")
                                                if (line == "PAYLOAD_OK") break
                                                lines.add(line)
                                            }
                                            lines
                                        },
                                    )
                                    var forwarded = 0
                                    child.outputStream.bufferedWriter().use { control ->
                                        control.write("${client.localPort} ${server.localPort}\n")
                                        control.flush()
                                        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(40)
                                        while (!payload.isDone && child.isAlive && System.nanoTime() < deadline) {
                                            for (session in listOf(client, server)) {
                                                val step = session.step()
                                                forwarded += step.sentPackets + step.receivedPackets
                                                assertEquals(PersonalVpnRelaySession.State.ACTIVE, step.state)
                                            }
                                        }
                                        assertTrue(payload.isDone && child.isAlive, "missing relay payload acknowledgement")
                                        control.write("STOP\n")
                                    }
                                    assertTrue(child.waitFor(1, TimeUnit.SECONDS), "CLI native relay fixture timed out")
                                    assertEquals(0, child.exitValue())
                                    val lines = payload.get(1, TimeUnit.SECONDS)
                                    assertTrue(forwarded >= 4)
                                    val metrics = assertNotNull(
                                        lines.singleOrNull {
                                            it.matches(Regex("RELAY_METRICS tcp_connect_echo_ms=[0-9]+ udp_echo_ms=[0-9]+ dns_ms=[0-9]+"))
                                        },
                                    )
                                    val label = if (persistent) "CLI_WIREGUARD_PERSISTENT" else "CLI_WIREGUARD"
                                    println("$label $metrics forwarded=$forwarded handshakes=${listener.completedHandshakes}")
                                    assertTrue(operator.revoke(id))
                                    assertEquals(PersonalVpnRelaySession.State.FAILED, client.step().state)
                                }
                            }
                        }
                    } finally {
                        if (child.isAlive) {
                            child.destroyForcibly()
                            child.waitFor(5, TimeUnit.SECONDS)
                        }
                        persistentOwners.forEach { it.close() }
                        output.close()
                        reader.shutdownNow()
                    }
                }
            }
        }
    }

    /** Baseline for the actual TLS listener, not a bandwidth claim.
     * Each sample is a complete send/receive of an opaque datagram.
     */
    @Test fun measuresBidirectionalTlsDatagramBaseline() = tls { serverContext, clientContext ->
        PersonalVpnRelay().use { relay ->
            val pair = assertNotNull(relay.provision(key(3), key(4)))
            RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay)).use { listener ->
                val origin = "https://127.0.0.1:${listener.port}"
                fun transport(secret: Secret) = assertNotNull(
                    PersonalVpnRelayHttps.createBound(origin, secret) {
                        (it.openConnection() as HttpsURLConnection).apply { sslSocketFactory = clientContext.socketFactory }
                    },
                )
                val a = transport(pair.clientCapability)
                val b = transport(pair.serverCapability)
                assertTrue(a.attach())
                assertTrue(b.attach())
                for (size in listOf(64, 512, 1420, 2048)) {
                    val samples = ArrayList<Long>()
                    repeat(8) { n ->
                        val bytes = ByteArray(size) { (it + n).toByte() }
                        val start = System.nanoTime()
                        assertEquals(Kind.ACCEPTED, a.exchange(Kind.SEND, bytes)?.kind)
                        assertContentEquals(bytes, b.exchange(Kind.RECEIVE)?.payload)
                        assertEquals(Kind.ACCEPTED, b.exchange(Kind.SEND, bytes)?.kind)
                        assertContentEquals(bytes, a.exchange(Kind.RECEIVE)?.payload)
                        samples.add(TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - start))
                    }
                    samples.sort()
                    println("CLI_RELAY_BASELINE bytes=$size samples=${samples.size} median_us=${(samples[3] + samples[4]) / 2} max_us=${samples.last()}")
                    val duplex = ArrayList<Long>()
                    repeat(8) { n ->
                        val bytes = ByteArray(size) { (it + n).toByte() }
                        val start = System.nanoTime()
                        assertEquals(Kind.ACCEPTED, a.exchange(Kind.SEND_RECEIVE, bytes)?.kind)
                        val response = assertNotNull(b.exchange(Kind.SEND_RECEIVE, bytes))
                        assertEquals(Kind.ACCEPTED_DATAGRAM, response.kind)
                        assertContentEquals(bytes, response.payload)
                        assertContentEquals(bytes, a.exchange(Kind.RECEIVE)?.payload)
                        duplex.add(TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - start))
                    }
                    duplex.sort()
                    println("CLI_RELAY_DUPLEX bytes=$size samples=${duplex.size} median_us=${(duplex[3] + duplex[4]) / 2} max_us=${duplex.last()}")
                }
                assertEquals(Kind.ACCEPTED, a.exchange(Kind.DETACH)?.kind)
                assertNull(b.exchange(Kind.RECEIVE))
            }
        }
    }

    @Test fun explicitPersistentTransportReusesTlsAndRotatesOnlyAfterConfirmedClose() = tls { serverContext, clientContext ->
        comparePersistent(serverContext, clientContext, false)
        comparePersistent(serverContext, clientContext, true)
    }

    private fun comparePersistent(serverContext: SSLContext, clientContext: SSLContext, lowLatency: Boolean) {
        PersonalVpnRelay().use { relay ->
            val pair = assertNotNull(relay.provision(key(5), key(6)))
            RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay), lowLatency = lowLatency).use { listener ->
                RelayPersistentTransport(listener.port, pair.clientCapability, clientContext, lowLatency).use { a ->
                    RelayPersistentTransport(listener.port, pair.serverCapability, clientContext, lowLatency).use { b ->
                        assertTrue(a.attach())
                        assertTrue(b.attach())
                        for (size in listOf(64, 512, 1420, 2048)) {
                            val before = listener.completedHandshakes
                            val samples = ArrayList<Long>()
                            repeat(8) { n ->
                                val bytes = ByteArray(size) { (it + n).toByte() }
                                val start = System.nanoTime()
                                assertEquals(Kind.ACCEPTED, a.exchange(Kind.SEND_RECEIVE, bytes)?.kind)
                                val response = assertNotNull(b.exchange(Kind.SEND_RECEIVE, bytes))
                                assertEquals(Kind.ACCEPTED_DATAGRAM, response.kind)
                                assertContentEquals(bytes, response.payload)
                                assertContentEquals(bytes, a.exchange(Kind.RECEIVE, ByteArray(0))?.payload)
                                samples.add(TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - start))
                            }
                            samples.sort()
                            val label = if (lowLatency) "CLI_RELAY_PERSISTENT_NODELAY" else "CLI_RELAY_PERSISTENT_CONTROL"
                            println(
                                "$label bytes=$size samples=8 median_us=${(samples[3] + samples[4]) / 2} " +
                                    "max_us=${samples.last()} new_handshakes=${listener.completedHandshakes - before}",
                            )
                        }
                        // 2 initial handshakes plus at least one bounded rotation.
                        assertTrue(listener.completedHandshakes in 3..6)
                        assertTrue(relay.revoke(pair.pair))
                        assertNull(a.exchange(Kind.RECEIVE, ByteArray(0)))
                        assertNull(a.exchange(Kind.RECEIVE, ByteArray(0)))
                    }
                }
            }
        }
    }

    /** Equal four-packet workload in both modes. Actual session steps and
     * UDP delivery; no timing threshold and no external network.
     */
    @Test fun measuresPersistentBurstBatchAgainstDuplex() = tls { serverContext, clientContext ->
        for (batch in listOf(false, true)) {
            for (size in listOf(64, 512, 1420, 2048)) {
                PersonalVpnRelay().use { relay ->
                    val pair = assertNotNull(relay.provision(key(9), key(10)))
                    RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay)).use { listener ->
                        RelayPersistentTransport(listener.port, pair.clientCapability, clientContext).use { a ->
                            RelayPersistentTransport(listener.port, pair.serverCapability, clientContext).use { b ->
                                var requests = 0
                                fun mode(delegate: RelayPersistentTransport) = object : PersonalVpnRelaySession.Transport by delegate {
                                    override val batching = batch
                                    override fun exchange(kind: Kind, payload: ByteArray): com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Frame? {
                                        requests++
                                        return delegate.exchange(kind, payload)
                                    }
                                }
                                val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
                                fun udp() = DatagramSocket(InetSocketAddress(loop, 0)).apply { soTimeout = 2_000 }
                                udp().use { ap ->
                                    udp().use { bp ->
                                        udp().use { ab ->
                                            udp().use { bb ->
                                                ap.connect(loop, ab.localPort); ab.connect(loop, ap.localPort)
                                                bp.connect(loop, bb.localPort); bb.connect(loop, bp.localPort)
                                                val client = assertNotNull(PersonalVpnRelaySession.start(ab, mode(a)) { true })
                                                val server = assertNotNull(PersonalVpnRelaySession.start(bb, mode(b)) { true })
                                                client.use {
                                                    server.use {
                                                        val samples = ArrayList<Long>()
                                                        repeat(4) { sample ->
                                                            val outbound = List(4) { n -> ByteArray(size) { (it + n + sample).toByte() } }
                                                            val inbound = List(4) { n -> ByteArray(size) { (it + n + sample + 19).toByte() } }
                                                            for (wire in outbound) ap.send(DatagramPacket(wire, wire.size, ap.remoteSocketAddress))
                                                            for (wire in inbound) bp.send(DatagramPacket(wire, wire.size, bp.remoteSocketAddress))
                                                            var sent = 0
                                                            var received = 0
                                                            val start = System.nanoTime()
                                                            for (iteration in 0 until 8) {
                                                                for (session in listOf(client, server)) {
                                                                    val step = session.step()
                                                                    assertEquals(PersonalVpnRelaySession.State.ACTIVE, step.state)
                                                                    assertEquals(0, step.droppedPackets)
                                                                    sent += step.sentPackets
                                                                    received += step.receivedPackets
                                                                }
                                                                if (received == 8) break
                                                            }
                                                            assertEquals(8, sent)
                                                            assertEquals(8, received)
                                                            samples.add(TimeUnit.NANOSECONDS.toMicros(System.nanoTime() - start))
                                                            fun verify(socket: DatagramSocket, expected: List<ByteArray>) {
                                                                for (wire in expected) {
                                                                    val packet = DatagramPacket(ByteArray(2048), 2048)
                                                                    socket.receive(packet)
                                                                    assertContentEquals(wire, packet.data.copyOf(packet.length))
                                                                }
                                                            }
                                                            verify(bp, outbound)
                                                            verify(ap, inbound)
                                                        }
                                                        samples.sort()
                                                        println(
                                                            "CLI_RELAY_BURST batch=$batch bytes=$size samples=4 packets=32 requests=$requests " +
                                                                "median_us=${(samples[1] + samples[2]) / 2} max_us=${samples.last()}",
                                                        )
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    @Test fun recoveryThroughActualTlsRetiresOnlyOldRole() = tls { serverContext, clientContext ->
        val clock = ManualClock()
        PersonalVpnRelay(clock).use { relay ->
            RelayOperator(relay).use { operator ->
                val (id, pair) = assertNotNull(operator.issue(key(11), key(12), recoverable = true))
                RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay)).use { listener ->
                    val origin = "https://127.0.0.1:${listener.port}"
                    fun open(url: java.net.URL) = (url.openConnection() as HttpsURLConnection).apply {
                        sslSocketFactory = clientContext.socketFactory
                    }
                    val grant = assertNotNull(pair.clientRecovery)
                    val recovery = assertNotNull(PersonalVpnRelayRecoveryHttps.createBound(origin, grant, ::open))
                    val wrong = assertNotNull(PersonalVpnRelayRecoveryHttps.createBound(origin, pair.clientCapability, ::open))
                    assertNull(wrong.renew { true })
                    RelayPersistentTransport(listener.port, pair.serverCapability, clientContext).use { server ->
                        RelayPersistentTransport(listener.port, pair.clientCapability, clientContext).use { old ->
                            assertTrue(old.attach())
                            assertTrue(server.attach())
                            assertEquals(Kind.ACCEPTED, old.exchange(Kind.SEND, ByteArray(64))?.kind)
                            assertNull(recovery.renew { false })
                            val token = assertNotNull(recovery.renew { true })
                            assertNull(recovery.renew { true })
                            assertNull(old.exchange(Kind.RECEIVE, ByteArray(0)))
                            assertEquals(Kind.UNAVAILABLE, server.exchange(Kind.RECEIVE, ByteArray(0))?.kind)
                            RelayPersistentTransport(listener.port, token, clientContext).use { fresh ->
                                assertTrue(fresh.attach())
                                val packet = ByteArray(2048) { 37 }
                                assertEquals(Kind.ACCEPTED, fresh.exchange(Kind.SEND, packet)?.kind)
                                assertContentEquals(packet, server.exchange(Kind.RECEIVE, ByteArray(0))?.payload)
                                assertTrue(operator.revoke(id))
                                assertNull(fresh.exchange(Kind.RECEIVE, ByteArray(0)))
                            }
                        }
                    }
                    clock.advance(PersonalVpnRelay.RENEW_INTERVAL_MS)
                    assertNull(recovery.renew { true })
                }
            }
        }
    }

    @Test fun persistentConnectionRejectsRoleSwitch() = tls { serverContext, clientContext ->
        PersonalVpnRelay().use { relay ->
            val pair = assertNotNull(relay.provision(key(7), key(8)))
            RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay)).use { listener ->
                (clientContext.socketFactory.createSocket("127.0.0.1", listener.port) as SSLSocket).use { socket ->
                    socket.soTimeout = 5_000
                    socket.startHandshake()
                    fun attach(secret: Secret) {
                        val h = head("${RelayTlsServer.REUSE_HEADER}: 1\r\n").replace(token, secret.reveal())
                        socket.outputStream.write(h.encodeToByteArray() + byteArrayOf(1))
                        socket.outputStream.flush()
                    }
                    val input = java.io.BufferedInputStream(socket.inputStream)
                    attach(pair.clientCapability)
                    assertTrue(assertNotNull(readPersistentReply(input)).keep)
                    attach(pair.serverCapability)
                    assertNull(readPersistentReply(input))
                    // Rejected role-switch did not consume server attachment.
                    RelayPersistentTransport(listener.port, pair.serverCapability, clientContext).use {
                        assertTrue(it.attach())
                    }
                }
            }
        }
    }

    private fun tls(block: (SSLContext, SSLContext) -> Unit) {
        val directory = Files.createTempDirectory("dppass-relay-cli-tls").toFile()
        val password = "fixture-only".toCharArray()
        try {
            val path = File(directory, "fixture.p12")
            val bin = File(System.getProperty("java.home"), "bin")
            val keytool = File(bin, if (File.separatorChar == '\\') "keytool.exe" else "keytool")
            val process = ProcessBuilder(
                keytool.path, "-genkeypair", "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "2", "-dname", "CN=127.0.0.1", "-ext", "SAN=ip:127.0.0.1",
                "-storetype", "PKCS12", "-keystore", path.path, "-storepass", String(password), "-noprompt",
            )
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
            try { assertTrue(process.waitFor(30, TimeUnit.SECONDS) && process.exitValue() == 0) } finally { if (process.isAlive) process.destroyForcibly() }
            val keys = KeyStore.getInstance("PKCS12").apply { path.inputStream().use { load(it, password) } }
            val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                load(null, null)
                setCertificateEntry("fixture", keys.getCertificate("fixture"))
            }
            val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
            val client = SSLContext.getInstance("TLS").apply { init(null, tm.trustManagers, null) }
            block(BrokerCli.tlsContext(path, password), client)
        } finally {
            password.fill(' ')
            directory.deleteRecursively()
        }
    }
}

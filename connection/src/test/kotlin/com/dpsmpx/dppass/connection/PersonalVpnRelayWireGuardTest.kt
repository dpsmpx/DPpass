package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayDatagram.Result
import com.dpsmpx.dppass.diagnostics.Secret
import org.junit.jupiter.api.Assumptions.assumeTrue
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/** Real native WG peers; all data travels through the production-independent
 * Kotlin relay core, API and UDP adapters. Only public fixture data is on stdio.
 */
class PersonalVpnRelayWireGuardTest {
    @Test fun realWireGuardHandshakeAndPayloadThroughRelay() {
        runFixture(false)
    }

    @Test fun realWireGuardHandshakeAndPayloadThroughHttpsRelay() {
        runFixture(true)
    }

    private fun runFixture(https: Boolean) {
        val binary = System.getenv("DPPASS_RELAY_FIXTURE_BINARY")
        assumeTrue(binary != null, "native fixture built explicitly by Linux CI")
        // TLS setup precedes native child startup, so certificate generation
        // does not consume the native fixture's bounded execution time.
        PersonalVpnRelay().use { relay ->
            val api = PersonalVpnRelayApi(relay)
            val tls = if (https) PersonalVpnRelayTlsFixture.start(api) else null
            tls.use {
                runNative(checkNotNull(binary), relay, api, tls)
            }
        }
    }

    private fun runNative(
        binary: String,
        relay: PersonalVpnRelay,
        api: PersonalVpnRelayApi,
        tls: PersonalVpnRelayTlsFixture?,
    ) {
        val child = ProcessBuilder(
            binary, "-test.run=^TestPersonalVpnRelayExternalFixture$", "-test.timeout=50s",
        ).apply {
            environment()["DPPASS_RELAY_FIXTURE_CHILD"] = "1"
            redirectError(ProcessBuilder.Redirect.INHERIT)
        }.start()
        val reader = Executors.newSingleThreadExecutor()
        val output = child.inputStream.bufferedReader()
        try {
            val ready = reader.submit(Callable { output.readLine() }).get(15, TimeUnit.SECONDS)
            val fields = assertNotNull(ready).split(" ")
            assertEquals(5, fields.size)
            assertEquals("READY", fields[0])
            val cp = fields[1].toInt()
            val sp = fields[2].toInt()
            assertTrue(cp in 1..65535 && sp in 1..65535 && cp != sp)
            val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            run {
                val p = assertNotNull(relay.provision(fields[4], fields[3]))
                if (tls != null) {
                    assertFalse(assertNotNull(PersonalVpnRelayHttps.create(tls.origin, p.clientCapability)).attach())
                    assertFalse(tls.transport(p.clientCapability, tls.origin.replace("127.0.0.1", "localhost")).attach())
                    assertEquals(0, tls.acceptedRequests.get())
                }
                val clientTransport = tls?.transport(p.clientCapability)
                val serverTransport = tls?.transport(p.serverCapability)
                fun attach(secret: Secret) {
                    assertEquals(200, api.post(PersonalVpnRelayApi.ATTACH, secret, byteArrayOf(1)).status)
                }
                if (clientTransport != null && serverTransport != null) {
                    assertTrue(clientTransport.attach())
                    assertTrue(serverTransport.attach())
                } else {
                    attach(p.clientCapability)
                    attach(p.serverCapability)
                }
                fun adapter(socket: DatagramSocket, secret: Secret, transport: PersonalVpnRelayHttps?): PersonalVpnRelayDatagram =
                    assertNotNull(
                        PersonalVpnRelayDatagram.create(socket) { kind, payload ->
                            if (transport != null) {
                                transport.exchange(kind, payload)
                            } else {
                                val reply = api.post(PersonalVpnRelayApi.EXCHANGE, secret, PersonalVpnRelayFrames.encode(kind, payload))
                                if (reply.status == 200) PersonalVpnRelayFrames.decode(reply.body()) else null
                            }
                        },
                    )
                DatagramSocket(InetSocketAddress(loop, 0)).use { cs ->
                    DatagramSocket(InetSocketAddress(loop, 0)).use { ss ->
                        cs.connect(loop, cp)
                        ss.connect(loop, sp)
                        adapter(cs, p.clientCapability, clientTransport).use { ca ->
                            adapter(ss, p.serverCapability, serverTransport).use { sa ->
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
                                    control.write("${cs.localPort} ${ss.localPort}\n")
                                    control.flush()
                                    val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(40)
                                    while (!payload.isDone && child.isAlive && System.nanoTime() < deadline) {
                                        for ((index, result) in listOf(ca.upload(), sa.download(), sa.upload(), ca.download()).withIndex()) {
                                            assertTrue(result in setOf(Result.FORWARDED, Result.IDLE, Result.DROPPED), "relay step $index: $result")
                                            if (result == Result.FORWARDED) forwarded++
                                        }
                                    }
                                    assertTrue(payload.isDone && child.isAlive, "missing relay payload acknowledgement")
                                    control.write("STOP\n")
                                }
                                assertTrue(child.waitFor(1, TimeUnit.SECONDS), "native relay fixture timed out")
                                assertEquals(0, child.exitValue())
                                payload.get(1, TimeUnit.SECONDS)
                                assertTrue(forwarded >= 4, "relay did not carry both directions")
                                if (tls != null) assertTrue(tls.acceptedRequests.get() >= forwarded + 2)
                                assertTrue(relay.revoke(p.pair))
                                assertEquals(Result.FAILED, ca.download())
                                assertTrue(cs.isClosed)
                            }
                        }
                    }
                }
            }
        } finally {
            if (child.isAlive) {
                child.destroyForcibly()
                child.waitFor(5, TimeUnit.SECONDS)
            }
            output.close()
            reader.shutdownNow()
        }
    }
}

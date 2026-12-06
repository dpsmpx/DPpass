package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PersonalVpnRelayDatagram.Result
import com.dpsmpx.dppass.diagnostics.Secret
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue

/** Real native WG peers; all data travels through the production-independent
 * Kotlin relay core, API and UDP adapters. Only public fixture data is on stdio.
 */
class PersonalVpnRelayWireGuardTest {
    @Test fun realWireGuardHandshakeAndPayloadThroughRelay() {
        val binary = System.getenv("DPPASS_RELAY_FIXTURE_BINARY")
        assumeTrue(binary != null, "native fixture built explicitly by Linux CI")
        val child = ProcessBuilder(
            checkNotNull(binary), "-test.run=^TestPersonalVpnRelayExternalFixture$", "-test.timeout=50s",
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
            PersonalVpnRelay().use { relay ->
                val p = assertNotNull(relay.provision(fields[4], fields[3]))
                val api = PersonalVpnRelayApi(relay)
                fun attach(secret: Secret) {
                    assertEquals(200, api.post(PersonalVpnRelayApi.ATTACH, secret, byteArrayOf(1)).status)
                }
                attach(p.clientCapability)
                attach(p.serverCapability)
                fun adapter(socket: DatagramSocket, secret: Secret): PersonalVpnRelayDatagram =
                    assertNotNull(PersonalVpnRelayDatagram.create(socket) { kind, payload ->
                        val reply = api.post(PersonalVpnRelayApi.EXCHANGE, secret, PersonalVpnRelayFrames.encode(kind, payload))
                        if (reply.status == 200) PersonalVpnRelayFrames.decode(reply.body()) else null
                    })
                DatagramSocket(InetSocketAddress(loop, 0)).use { cs ->
                    DatagramSocket(InetSocketAddress(loop, 0)).use { ss ->
                        cs.connect(loop, cp)
                        ss.connect(loop, sp)
                        adapter(cs, p.clientCapability).use { ca ->
                            adapter(ss, p.serverCapability).use { sa ->
                                child.outputStream.bufferedWriter().use {
                                    it.write("${cs.localPort} ${ss.localPort}\n")
                                    it.flush()
                                }
                                val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(40)
                                var forwarded = 0
                                while (child.isAlive && System.nanoTime() < deadline) {
                                    for (result in listOf(ca.upload(), sa.download(), sa.upload(), ca.download())) {
                                        assertTrue(result in setOf(Result.FORWARDED, Result.IDLE, Result.DROPPED))
                                        if (result == Result.FORWARDED) forwarded++
                                    }
                                }
                                assertTrue(child.waitFor(1, TimeUnit.SECONDS), "native relay fixture timed out")
                                assertEquals(0, child.exitValue())
                                assertTrue(output.readLines().contains("PAYLOAD_OK"))
                                assertTrue(forwarded >= 4, "relay did not carry both directions")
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

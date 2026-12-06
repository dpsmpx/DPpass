package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnRelay
import com.dpsmpx.dppass.connection.PersonalVpnRelayApi
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames.Kind
import com.dpsmpx.dppass.connection.PersonalVpnRelayHttps
import com.dpsmpx.dppass.diagnostics.Secret
import java.io.ByteArrayInputStream
import java.io.File
import java.net.Socket
import java.net.SocketException
import java.nio.file.Files
import java.security.KeyStore
import java.util.Base64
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
        for (extra in listOf("Content-Length: 1\r\n", "Authorization: Bearer $token\r\n", "Host: x\r\n",
            "Transfer-Encoding: chunked\r\n", "Expect: 100-continue\r\n", "Upgrade: websocket\r\n",
            " folded: x\r\n", "X: " + "x".repeat(8192) + "\r\n")) assertNull(parse(head(extra)))
        for (length in listOf("0", "+1", "01", "2053", "999999999")) assertNull(parse(head(length = length)))
        assertNull(parse(head().replace("\r\n", "\n")))
        assertNull(parse(head().replace("HTTP/1.1", "HTTP/1.0")))
    }

    @Test fun actualCliTlsListenerTransfersMaximumFrameAndRevokes() = tls { serverContext, clientContext ->
        PersonalVpnRelay().use { relay ->
            val pair = assertNotNull(relay.provision(key(1), key(2)))
            RelayTlsServer.start(0, serverContext, PersonalVpnRelayApi(relay)).use { server ->
                val origin = "https://127.0.0.1:${server.port}"
                fun transport(secret: Secret) = assertNotNull(PersonalVpnRelayHttps.createBound(origin, secret) {
                    (it.openConnection() as HttpsURLConnection).apply { sslSocketFactory = clientContext.socketFactory }
                })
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
                val transport = assertNotNull(PersonalVpnRelayHttps.createBound(origin, pair.clientCapability) {
                    (it.openConnection() as HttpsURLConnection).apply { sslSocketFactory = clientContext.socketFactory }
                })
                assertTrue(transport.attach())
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
            val process = ProcessBuilder(keytool.path, "-genkeypair", "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048",
                "-validity", "2", "-dname", "CN=127.0.0.1", "-ext", "SAN=ip:127.0.0.1",
                "-storetype", "PKCS12", "-keystore", path.path, "-storepass", String(password), "-noprompt")
                .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
            try { assertTrue(process.waitFor(30, TimeUnit.SECONDS) && process.exitValue() == 0) }
            finally { if (process.isAlive) process.destroyForcibly() }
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

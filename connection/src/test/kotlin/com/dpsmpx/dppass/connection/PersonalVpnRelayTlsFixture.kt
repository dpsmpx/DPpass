package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.Secret
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.file.Files
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/** Test-only TLS listener, no production deployment or global trust changes. */
internal class PersonalVpnRelayTlsFixture private constructor(
    private val listener: HttpsServer,
    private val clientContext: SSLContext,
    val acceptedRequests: AtomicInteger,
) : AutoCloseable {
    val origin: String get() = "https://127.0.0.1:${listener.address.port}"

    fun transport(credential: Secret, host: String = origin): PersonalVpnRelayHttps =
        PersonalVpnRelayHttps(host, credential, open = {
            (it.openConnection() as HttpsURLConnection).apply {
                sslSocketFactory = clientContext.socketFactory
            }
        })

    override fun close() {
        listener.stop(0)
    }

    companion object {
        fun start(api: PersonalVpnRelayApi): PersonalVpnRelayTlsFixture {
            val directory = Files.createTempDirectory("dppass-relay-tls").toFile()
            val password = "fixture-only".toCharArray()
            var listener: HttpsServer? = null
            var retained = false
            try {
                val path = File(directory, "fixture.p12")
                val bin = File(System.getProperty("java.home"), "bin")
                val keytool = File(bin, if (File.separatorChar == '\\') "keytool.exe" else "keytool")
                val process = ProcessBuilder(
                    keytool.path, "-genkeypair", "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048",
                    "-validity", "2", "-dname", "CN=127.0.0.1", "-ext", "SAN=ip:127.0.0.1",
                    "-storetype", "PKCS12", "-keystore", path.path, "-storepass", String(password), "-noprompt",
                ).redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start()
                try {
                    check(process.waitFor(30, TimeUnit.SECONDS) && process.exitValue() == 0)
                } finally {
                    if (process.isAlive) process.destroyForcibly()
                }
                val keys = KeyStore.getInstance("PKCS12").apply { path.inputStream().use { load(it, password) } }
                val km = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(keys, password) }
                val trust = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
                    load(null, null)
                    setCertificateEntry("fixture", keys.getCertificate("fixture"))
                }
                val tm = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply { init(trust) }
                val serverContext = SSLContext.getInstance("TLS").apply { init(km.keyManagers, null, null) }
                val clientContext = SSLContext.getInstance("TLS").apply { init(null, tm.trustManagers, null) }
                val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
                val server = HttpsServer.create(InetSocketAddress(loop, 0), 1)
                listener = server
                server.httpsConfigurator = HttpsConfigurator(serverContext)
                val count = AtomicInteger()
                server.createContext("/v1/relay/") { http ->
                    try {
                        val h = http.requestHeaders
                        val auth = h["Authorization"]?.singleOrNull()
                        val size = h["Content-Length"]?.singleOrNull()?.toIntOrNull()
                        if (http.requestMethod != "POST" || http.requestURI.rawQuery != null ||
                            auth == null || !auth.startsWith("Bearer ") || size == null ||
                            size !in 1..PersonalVpnRelayFrames.MAX_FRAME_BYTES ||
                            h["Transfer-Encoding"] != null ||
                            h["Content-Type"]?.singleOrNull() != PersonalVpnRendezvousHttps.MEDIA_TYPE
                        ) {
                            http.sendResponseHeaders(400, -1)
                        } else {
                            val body = http.requestBody.readNBytes(size + 1)
                            if (body.size != size) {
                                http.sendResponseHeaders(400, -1)
                            } else {
                                val reply = api.post(http.requestURI.rawPath, Secret(auth.removePrefix("Bearer ")), body)
                                val bytes = reply.body()
                                if (reply.status != 200) {
                                    http.sendResponseHeaders(reply.status, -1)
                                } else {
                                    count.incrementAndGet()
                                    http.responseHeaders.set("Content-Type", PersonalVpnRendezvousHttps.MEDIA_TYPE)
                                    http.sendResponseHeaders(200, bytes.size.toLong())
                                    http.responseBody.write(bytes)
                                }
                            }
                        }
                    } finally {
                        http.close()
                    }
                }
                server.start()
                retained = true
                return PersonalVpnRelayTlsFixture(server, clientContext, count)
            } finally {
                if (!retained) listener?.stop(0)
                password.fill(' ')
                directory.deleteRecursively()
            }
        }
    }
}

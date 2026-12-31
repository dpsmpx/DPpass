package com.dpsmpx.dppass.connection

import com.sun.net.httpserver.HttpHandler
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.URL
import java.nio.file.Files
import java.security.KeyStore
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManagerFactory

/** Доверие временному сертификату ограничено тестовыми соединениями на loopback. */
internal class LoopbackHttpsFixture private constructor(
    private val listener: HttpsServer,
    private val clientContext: SSLContext,
) : AutoCloseable {
    val origin: String get() = "https://127.0.0.1:${listener.address.port}"

    fun open(url: URL): HttpsURLConnection {
        require(url.protocol == "https" && url.host in setOf("127.0.0.1", "localhost") && url.port == listener.address.port)
        return (url.openConnection(Proxy.NO_PROXY) as HttpsURLConnection).apply {
            sslSocketFactory = clientContext.socketFactory
        }
    }

    override fun close() = listener.stop(0)

    companion object {
        fun start(pathPrefix: String, handler: HttpHandler): LoopbackHttpsFixture {
            val directory = Files.createTempDirectory("dppass-loopback-tls").toFile()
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
                server.createContext(pathPrefix, handler)
                server.start()
                retained = true
                return LoopbackHttpsFixture(server, clientContext)
            } finally {
                if (!retained) listener?.stop(0)
                password.fill(' ')
                directory.deleteRecursively()
            }
        }
    }
}

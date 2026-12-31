package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerApi
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerHost
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousHttps
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.storage.KeyProvider
import com.sun.net.httpserver.Headers
import com.sun.net.httpserver.HttpsConfigurator
import com.sun.net.httpserver.HttpsServer
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.URI
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.KeyStore
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext

/** D-181: explicit local operator commands; no remote administration. */
internal object BrokerCli {
    fun run(args: List<String>): Int {
        val action = args.firstOrNull() ?: throw UsageError("нужна команда rendezvous-broker")
        val expected = when (action) {
            "serve", "issue", "revoke" -> 5
            "register", "remove" -> 4
            else -> throw UsageError("неизвестная команда брокера")
        }
        if (args.size != expected) throw UsageError("неверное число параметров брокера")
        val console = System.console() ?: run {
            System.err.println("брокеру требуется интерактивный терминал")
            return 1
        }
        val keyFile = File(args[2]).toPath()
        val key = try {
            if (!Files.isRegularFile(keyFile, LinkOption.NOFOLLOW_LINKS)) return 1
            Files.newInputStream(keyFile, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(33) }
        } catch (_: IOException) {
            return 1
        }
        if (key.size != 32 || key.all { it == 0.toByte() }) {
            key.fill(0)
            System.err.println("нужен отдельный 32-байтовый случайный ключ реестра")
            return 1
        }
        return try {
            val result = PersonalVpnRendezvousBrokerHost.open(File(args[1]), KeyProvider { Outcome.Success(key.copyOf()) })
            val host = result.valueOrNull() ?: run {
                System.err.println("реестр брокера не открыт")
                return 1
            }
            host.use {
                val broker = host.broker
                when (action) {
                    "serve" -> {
                        val port = args[4].toIntOrNull()?.takeIf { it in 1024..65535 }
                            ?: throw UsageError("порт брокера: 1024..65535")
                        val password = console.readPassword("Пароль TLS PKCS12: ") ?: return 1
                        val context = try { tlsContext(File(args[3]), password) } finally { password.fill(' ') }
                        val server = BrokerLoopbackServer.start(port, context, PersonalVpnRendezvousBrokerApi(broker))
                        val done = CountDownLatch(1)
                        val hook = Thread({
                            try { server.close() } finally { done.countDown() }
                        }, "dppass-broker-shutdown")
                        try {
                            Runtime.getRuntime().addShutdownHook(hook)
                            console.printf("Rendezvous HTTPS: 127.0.0.1:%d (только loopback)%n", server.port)
                            done.await()
                            0
                        } finally {
                            server.close()
                            try { Runtime.getRuntime().removeShutdownHook(hook) } catch (_: IllegalStateException) { }
                        }
                    }
                    "register" -> {
                        val secret = broker.register(args[3]) ?: return 1
                        console.printf("Сохраните полномочие владельца (показывается один раз): %s%n", secret.reveal())
                        0
                    }
                    else -> {
                        val chars = console.readPassword("Полномочие владельца: ") ?: return 1
                        val credential = try { Secret(String(chars)) } finally { chars.fill(' ') }
                        when (action) {
                            "issue" -> {
                                val secret = broker.issue(args[3], credential, args[4]) ?: return 1
                                console.printf("Передайте полномочие клиенту защищённым способом: %s%n", secret.reveal())
                                0
                            }
                            "revoke" -> if (broker.revoke(args[3], credential, args[4])) 0 else 1
                            "remove" -> if (broker.removeOwner(args[3], credential)) 0 else 1
                            else -> 1
                        }
                    }
                }
            }
        } catch (_: IOException) {
            System.err.println("операция брокера не выполнена")
            1
        } catch (_: java.security.GeneralSecurityException) {
            System.err.println("TLS-конфигурация не подтверждена")
            1
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            1
        } finally { key.fill(0) }
    }

    internal fun tlsContext(file: File, password: CharArray): SSLContext {
        val keys = KeyStore.getInstance("PKCS12")
        file.inputStream().use { keys.load(it, password) }
        val manager = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm())
        manager.init(keys, password)
        return SSLContext.getInstance("TLS").apply { init(manager.keyManagers, null, null) }
    }
}

/** Strict HTTP framing, checked before reading the bounded body. */
internal class BrokerHttpRequest(val path: String, val credential: Secret, val length: Int, val reuse: Boolean = false)

internal fun brokerHttpRequest(method: String, uri: URI, headers: Headers): BrokerHttpRequest? {
    val a = PersonalVpnRendezvousBrokerApi
    return boundedHttpRequest(method, uri, headers, setOf(a.SUBMIT, a.RECEIVE, a.CANCEL, a.POLL, a.RESPOND), a.MAX_BODY)
}

internal fun boundedHttpRequest(
    method: String, uri: URI, headers: Headers, paths: Set<String>, maxBody: Int,
): BrokerHttpRequest? {
    if (method != "POST" || uri.isAbsolute || uri.rawQuery != null || uri.rawFragment != null ||
        uri.rawPath !in paths ||
        headers["Transfer-Encoding"] != null || headers["Content-Encoding"] != null
    ) {
        return null
    }
    val auth = headers["Authorization"]?.singleOrNull() ?: return null
    if (!auth.matches(Regex("Bearer [A-Za-z0-9_-]{43}"))) return null
    val length = headers["Content-Length"]?.singleOrNull()?.toIntOrNull() ?: return null
    if (length !in 1..maxBody || headers["Content-Type"]?.singleOrNull() != PersonalVpnRendezvousHttps.MEDIA_TYPE) return null
    return BrokerHttpRequest(uri.rawPath, Secret(auth.removePrefix("Bearer ")), length)
}

/**
 * JVM-only lab/loopback listener. No public bind, no HTTP fallback.
 * JDK HttpServer does not provide portable per-connection read deadlines;
 * do not expose this listener to untrusted networks or reverse proxies.
 */
internal class BrokerLoopbackServer private constructor(
    private val listener: HttpsServer,
    private val workers: ThreadPoolExecutor,
) : AutoCloseable {
    val port: Int get() = listener.address.port
    private var closed = false

    @Synchronized override fun close() {
        if (closed) return
        closed = true
        try { listener.stop(0) } finally { workers.shutdownNow() }
    }

    companion object {
        fun start(port: Int, context: SSLContext, api: PersonalVpnRendezvousBrokerApi): BrokerLoopbackServer =
            start(port, context, ::brokerHttpRequest, api::post)

        internal fun start(
            port: Int, context: SSLContext,
            parse: (String, URI, Headers) -> BrokerHttpRequest?,
            post: (String, Secret, ByteArray) -> PersonalVpnRendezvousBrokerApi.Reply,
        ): BrokerLoopbackServer {
            require(port in 0..65535)
            val loop = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
            val listener = HttpsServer.create(InetSocketAddress(loop, port), 8)
            val workers = ThreadPoolExecutor(
                4, 4, 0, TimeUnit.MILLISECONDS, ArrayBlockingQueue(16),
                { task -> Thread(task, "dppass-broker-http").apply { isDaemon = true } },
            )
            try {
                listener.httpsConfigurator = HttpsConfigurator(context)
                listener.executor = workers
                listener.createContext("/") { exchange ->
                    try {
                        val request = parse(exchange.requestMethod, exchange.requestURI, exchange.requestHeaders)
                        if (request == null) {
                            exchange.sendResponseHeaders(400, -1)
                        } else {
                            val body = exchange.requestBody.readNBytes(request.length + 1)
                            if (body.size != request.length) {
                                exchange.sendResponseHeaders(400, -1)
                            } else {
                                val result = post(request.path, request.credential, body)
                                val response = result.body()
                                exchange.responseHeaders.set("Cache-Control", "no-store")
                                if (response.isEmpty()) {
                                    exchange.sendResponseHeaders(result.status, -1)
                                } else {
                                    exchange.responseHeaders.set("Content-Type", PersonalVpnRendezvousHttps.MEDIA_TYPE)
                                    exchange.sendResponseHeaders(result.status, response.size.toLong())
                                    exchange.responseBody.write(response)
                                }
                            }
                        }
                    } finally { exchange.close() }
                }
                listener.start()
                return BrokerLoopbackServer(listener, workers)
            } catch (e: Exception) {
                try { listener.stop(0) } finally { workers.shutdownNow() }
                throw e
            }
        }
    }
}

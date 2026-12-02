package com.dpsmpx.dppass.app

import android.net.LocalServerSocket
import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.system.Os
import com.dpsmpx.dppass.core.Clock
import kotlinx.coroutines.delay
import java.io.File
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.concurrent.TimeUnit

/** Original ciadpi with a same-UID, private SCM_RIGHTS socket protection service. */
internal class ByeDpiRuntime private constructor(
    val port: Int,
    val token: String,
    private val process: java.lang.Process,
    private val bound: LocalSocket,
    private val server: LocalServerSocket,
    private val path: File,
    private val quality: ByeDpiQuality,
) : AutoCloseable {
    val isAlive: Boolean get() = process.isAlive && path.exists()

    fun passiveQuality(): LongArray? = if (isAlive) quality.latest(android.os.SystemClock.elapsedRealtime()) else null

    override fun close() {
        process.destroy()
        if (!process.waitFor(500, TimeUnit.MILLISECONDS)) process.destroyForcibly()
        runCatching { server.close() }
        runCatching { bound.close() }
        path.delete()
    }

    companion object {
        fun executable(context: android.content.Context): File =
            File(context.applicationInfo.nativeLibraryDir, "libciadpi.so").also {
                check(it.isFile && it.canExecute()) { "Original ByeDPI executable is not bundled for this ABI" }
            }

        // First try plain, then use the upstream retry group only on its
        // documented timeout/reset/TLS-error events. Never invent success.
        val strategy = listOf("--auto=torst", "--timeout", "3", "--split", "1", "--tlsrec", "1+s")

        suspend fun start(vpn: VpnService): ByeDpiRuntime {
            val binary = executable(vpn)
            val random = SecureRandom()
            val token = ByteArray(24).also(random::nextBytes)
                .joinToString("") { "%02x".format(it.toInt() and 255) }
            val dir = File(vpn.noBackupFilesDir, "bd").apply { mkdirs() }
            val path = File(dir, "p-" + android.os.Process.myPid() + "-" + random.nextInt(0x10000).toString(16))
            check(path.absolutePath.toByteArray().size < 100 && !path.exists())
            val bound = LocalSocket()
            var server: LocalServerSocket? = null
            var process: java.lang.Process? = null
            val startupStatus = java.util.concurrent.atomic.AtomicReference("no_output")
            val quality = ByeDpiQuality()
            var lastStage = "spawn"
            try {
                bound.bind(LocalSocketAddress(path.absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
                val listener = LocalServerSocket(bound.fileDescriptor)
                server = listener
                Thread({
                    while (true) {
                        val client = try { listener.accept() } catch (_: Exception) { break }
                        client.use { socket ->
                            runCatching {
                                socket.soTimeout = 500
                                if (socket.peerCredentials.uid != android.os.Process.myUid()) return@runCatching
                                val request = socket.inputStream.read()
                                val fds = socket.ancillaryFileDescriptors.orEmpty()
                                try {
                                    if (request == 49 && fds.size == 1) {
                                        ParcelFileDescriptor.dup(fds[0]).use { fd ->
                                            // Upstream treats ANY reply as success. On
                                            // failure close without writing a single byte.
                                            if (vpn.protect(fd.fd)) {
                                                socket.outputStream.write(1)
                                                socket.outputStream.flush()
                                            }
                                        }
                                    }
                                } finally {
                                    fds.forEach { runCatching { Os.close(it) } }
                                }
                            }
                        }
                    }
                }, "dppass-bd-protect").apply { isDaemon = true }.start()
                val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
                val port = ServerSocket(0, 1, loopback).use { it.localPort }
                val child = ProcessBuilder(
                    listOf(
                        binary.absolutePath, "--ip", "127.0.0.1",
                        "--port", port.toString(), "--protect-path", path.absolutePath, "--no-domain",
                    ) + strategy,
                )
                    .redirectErrorStream(true).apply { environment()["DPPASS_SOCKS_TOKEN"] = token; environment()["DPPASS_TCP_QUALITY"] = "1" }.start()
                process = child
                Thread({
                    runCatching {
                        child.inputStream.use { input ->
                            val buffer = ByteArray(1024)
                            while (true) {
                                val n = input.read(buffer)
                                if (n < 0) break
                                quality.accept(buffer, n, android.os.SystemClock.elapsedRealtime())
                                val line = String(buffer, 0, n, Charsets.UTF_8).lowercase()
                                when {
                                    "invalid value" in line || "unknown option" in line || "unrecognized option" in line -> {
                                        startupStatus.set("invalid_arguments")
                                    }
                                    "address already in use" in line -> startupStatus.set("port_in_use")
                                    "permission denied" in line -> startupStatus.set("permission_denied")
                                    "bind" in line -> startupStatus.set("bind_error")
                                    "listen" in line -> startupStatus.set("listen_error")
                                    else -> startupStatus.compareAndSet("no_output", "output_present")
                                }
                            }
                        }
                    }
                }, "dppass-bd-io").apply { isDaemon = true }.start()
                val until = Clock.MONOTONIC.nowMillis() + 5_000
                while (child.isAlive && Clock.MONOTONIC.nowMillis() < until) {
                    val ready = runCatching {
                        Socket().use { s ->
                            // Loopback readiness is not an Internet egress socket.
                            lastStage = "loopback_connect"
                            s.bind(InetSocketAddress(loopback, 0))
                            s.connect(InetSocketAddress(loopback, port), 200)
                            s.soTimeout = 300
                            lastStage = "socks_method"
                            s.getOutputStream().write(byteArrayOf(5, 1, 2))
                            s.getOutputStream().flush()
                            val input = java.io.DataInputStream(s.getInputStream())
                            check(input.readUnsignedByte() == 5 && input.readUnsignedByte() == 2)
                            lastStage = "socks_auth"
                            val user = "dppass".toByteArray()
                            val pass = token.toByteArray()
                            s.getOutputStream().write(byteArrayOf(1, user.size.toByte()) + user + byteArrayOf(pass.size.toByte()) + pass)
                            s.getOutputStream().flush()
                            input.readUnsignedByte() == 1 && input.readUnsignedByte() == 0
                        }
                    }.getOrDefault(false)
                    if (ready) return ByeDpiRuntime(port, token, child, bound, listener, path, quality)
                    delay(40)
                }
                val exit = if (child.isAlive) "running" else child.exitValue().toString()
                error("ByeDPI startup: stage=$lastStage process=$exit native=${startupStatus.get()}")
            } catch (e: Exception) {
                process?.destroyForcibly()
                runCatching { server?.close() }
                runCatching { bound.close() }
                path.delete()
                throw e
            }
        }
    }
}

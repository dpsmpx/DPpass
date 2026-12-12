package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Json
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
import java.io.File
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

private const val KEY_BYTES = 44
private const val IO_TIMEOUT = 5_000

private fun fixtureStore(seed: Byte) =
    EncryptingBlobStore(InMemoryBlobStore(), KeyProvider { Outcome.Success(ByteArray(32) { seed }) })

private fun readPublicKey(input: DataInputStream): String {
    val key = ByteArray(KEY_BYTES).also(input::readFully).decodeToString()
    require(WireGuardKeys.canonical(key) == key)
    return key
}

/**
 * D-173: отдельный JVM-процесс владеет своим случайным серверным ключом
 * и реестром. stdin/stdout — только публичные параметры стенда.
 * Сетевой обмен идёт по TCP loopback, не через управляющие pipe.
 * Не production listener и не часть APK/CLI.
 */
object PersonalVpnRendezvousProcessFixture {
    @JvmStatic
    fun main(args: Array<String>) {
        require(args.isEmpty())
        val clientKey = readPublicKey(DataInputStream(System.`in`))
        val manager = PersonalVpnManagement(fixtureStore(41))
        val roster = checkNotNull(manager.initialize().valueOrNull())
        check(manager.approveLocal(clientKey).isSuccess)

        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { listener ->
            listener.soTimeout = IO_TIMEOUT
            val control = DataOutputStream(System.out)
            control.writeInt(listener.localPort)
            control.write(roster.serverPublicKey.encodeToByteArray())
            control.flush()

            var firstReply: ByteArray? = null
            repeat(4) { step ->
                // Последний запрос обслуживается уже после отзыва.
                if (step == 3) check(manager.revoke(clientKey).isSuccess)
                listener.accept().use { socket ->
                    socket.soTimeout = IO_TIMEOUT
                    val input = DataInputStream(socket.getInputStream())
                    val output = DataOutputStream(socket.getOutputStream())
                    check(input.readInt() == PersonalVpnRendezvous.REQUEST_BYTES)
                    val request = ByteArray(PersonalVpnRendezvous.REQUEST_BYTES).also(input::readFully)
                    val fresh = manager.answerRendezvous(request, "8.8.8.8", 51821, "1.1.1.1")
                    val reply = when (step) {
                        0 -> checkNotNull(fresh.valueOrNull()).also { firstReply = it.copyOf() }
                        1 -> checkNotNull(fresh.valueOrNull()).apply {
                            this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte()
                        }
                        2 -> {
                            check(fresh.isSuccess)
                            checkNotNull(firstReply)
                        }
                        else -> {
                            check(!fresh.isSuccess)
                            null
                        }
                    }
                    output.writeInt(reply?.size ?: 0)
                    if (reply != null) {
                        check(reply.size in 30..PersonalVpnRendezvous.MAX_RESPONSE)
                        output.write(reply)
                    }
                    output.flush()
                }
            }
        }
    }
}

class PersonalVpnRendezvousProcessTest {
    @Test
    fun independentServerProcessRejectsTamperReplayAndRevokedClient() {
        val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val pairs = PersonalVpnClientPairStore(fixtureStore(42))
        // Gradle test worker's java.class.path may contain only its bootstrap
        // JAR. Use actual class locations for the modules used by the child.
        val classpath = listOf(
            PersonalVpnRendezvousProcessFixture::class.java,
            PersonalVpnManagement::class.java,
            PersonalVpnIdentity::class.java,
            WireGuardKeys::class.java,
            Json::class.java,
            Outcome::class.java,
            InMemoryBlobStore::class.java,
            Unit::class.java,
        ).map { File(it.protectionDomain.codeSource.location.toURI()).path }
            .distinct().joinToString(File.pathSeparator)
        val bin = File(System.getProperty("java.home"), "bin")
        val java = File(bin, if (File.separatorChar == '\\') "java.exe" else "java")
        val child = ProcessBuilder(java.path, "-cp", classpath, PersonalVpnRendezvousProcessFixture::class.java.name)
            .redirectError(ProcessBuilder.Redirect.INHERIT)
            .start()
        val reader = Executors.newSingleThreadExecutor()
        try {
            DataOutputStream(child.outputStream).use { it.write(client.publicKey.encodeToByteArray()) }
            val ready = reader.submit(
                Callable {
                    DataInputStream(child.inputStream).use { input ->
                        val port = input.readInt()
                        require(port in 1..65535)
                        port to readPublicKey(input)
                    }
                },
            ).get(15, TimeUnit.SECONDS)
            val (port, serverKey) = ready
            val old = PersonalVpnClientConfig.Assignment(
                serverKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1",
            )
            assertTrue(pairs.pair(client, old, old.serverId).isSuccess)
            val exchange = PersonalVpnRendezvousExchange(pairs, ManualClock())
            val transport = PersonalVpnRendezvousExchange.Transport { request ->
                try {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), port), IO_TIMEOUT)
                        socket.soTimeout = IO_TIMEOUT
                        val output = DataOutputStream(socket.getOutputStream())
                        output.writeInt(request.size)
                        output.write(request)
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
            val next = old.copy(endpoint = "8.8.8.8", port = 51821)
            val updated = assertNotNull(exchange.refresh(transport).valueOrNull())
            assertEquals(next, updated.assignment)
            assertEquals(client.publicKey, updated.identity.publicKey)
            repeat(3) {
                assertFalse(exchange.refresh(transport).isSuccess)
                assertEquals(next, pairs.load().valueOrNull()?.assignment)
            }
            assertTrue(child.waitFor(10, TimeUnit.SECONDS), "дочерний стенд не завершился")
            assertEquals(0, child.exitValue())
        } finally {
            if (child.isAlive) {
                child.destroyForcibly()
                child.waitFor(5, TimeUnit.SECONDS)
            }
            child.inputStream.close()
            reader.shutdownNow()
        }
    }

    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "обмен стенда не подтверждён")
}

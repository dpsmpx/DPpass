package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.FileBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import java.io.File
import java.nio.channels.FileChannel
import java.nio.file.Files
import java.nio.file.Paths
import java.nio.file.StandardOpenOption
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Separate JVM checks the actual OS lock, not the in-process gate. */
object PersonalVpnBrokerLeaseProbe {
    @JvmStatic fun main(args: Array<String>) {
        require(args.size == 2)
        FileChannel.open(Paths.get(args[0]), StandardOpenOption.WRITE).use { channel ->
            val lock = channel.tryLock()
            try { check((lock != null) == args[1].toBooleanStrict()) }
            finally { lock?.release() }
        }
    }
}

class PersonalVpnRendezvousBrokerHostTest {
    private val clock = ManualClock()
    private val key = KeyProvider { Outcome.Success(ByteArray(32) { 71 }) }
    private val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val assignment = PersonalVpnClientConfig.Assignment(
        server.publicKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1",
    )

    private fun begin() = assertNotNull(
        PersonalVpnRendezvous.begin(client, assignment, assignment.serverId, clock).valueOrNull(),
    )

    private fun open(directory: File) =
        assertNotNull(PersonalVpnRendezvousBrokerHost.open(directory, key, clock).valueOrNull())

    @Test fun leaseExcludesSecondInstanceAndRealProcessUntilClose() {
        val root = Files.createTempDirectory("dppass-broker-lease").toFile()
        try {
            val first = open(root)
            try {
                assertFalse(PersonalVpnRendezvousBrokerHost.open(root, key, clock).isSuccess)
                assertFalse(PersonalVpnRendezvousBrokerHost.open(File(root, "."), key, clock).isSuccess)
                probe(root, false)
            } finally { first.close() }
            first.close()
            probe(root, true)
            open(root).use {
                assertFalse(PersonalVpnRendezvousBrokerHost.open(root, key, clock).isSuccess)
                probe(root, false)
            }
            probe(root, true)
            assertTrue(File(root, PersonalVpnRendezvousBrokerHost.LOCK_FILE).isFile)
        } finally { root.deleteRecursively() }
    }

    @Test fun closeInvalidatesOldApiAndRestoresCommittedRegistryOnly() {
        val root = Files.createTempDirectory("dppass-broker-close").toFile()
        try {
            val host = open(root)
            val old = host.broker
            val owner = assertNotNull(old.register(server.publicKey))
            val grant = assertNotNull(old.issue(server.publicKey, owner, client.publicKey))
            val api = PersonalVpnRendezvousBrokerApi(old)
            val session = PersonalVpnRendezvousBrokerSession { path, body -> api.post(path, grant, body) }
            val receipt = assertNotNull(session.submit(begin().wire()))
            val delivery = assertNotNull(old.poll(server.publicKey, owner))
            host.close()
            try {
                assertNull(old.register(client.publicKey))
                assertNull(old.issue(server.publicKey, owner, client.publicKey))
                assertFalse(old.revoke(server.publicKey, owner, client.publicKey))
                assertFalse(old.removeOwner(server.publicKey, owner))
                assertFalse(old.respond(server.publicKey, owner, delivery, ByteArray(30)))
                assertNull(session.receive(receipt))
                assertNull(session.submit(begin().wire()))
                open(root).use { reopened ->
                    val live = reopened.broker
                    assertNull(live.register(server.publicKey))
                    val request = begin()
                    val ticket = assertNotNull(live.submit(grant, request.wire()))
                    val polled = assertNotNull(live.poll(server.publicKey, owner))
                    val response = assertNotNull(PersonalVpnRendezvous.answer(server, assignment, polled.wire()).valueOrNull())
                    assertTrue(live.respond(server.publicKey, owner, polled, response))
                    assertTrue(request.complete(assertNotNull(live.receive(grant, ticket))).isSuccess)
                    host.close()
                    assertFalse(PersonalVpnRendezvousBrokerHost.open(root, key, clock).isSuccess)
                }
            } finally { host.close() }
        } finally { root.deleteRecursively() }
    }

    @Test fun failedOpenReleasesLeaseAndNeverReplacesCorruptRegistry() {
        val root = Files.createTempDirectory("dppass-broker-invalid").toFile()
        try {
            open(root).use { assertNotNull(it.broker.register(server.publicKey)) }
            val wrong = KeyProvider { Outcome.Success(ByteArray(32) { 72 }) }
            assertFalse(PersonalVpnRendezvousBrokerHost.open(root, wrong, clock).isSuccess)
            probe(root, true)
            open(root).use { assertNull(it.broker.register(server.publicKey)) }
            val data = File(root, PersonalVpnRendezvousBrokerHost.DATA_DIRECTORY)
            val encrypted = EncryptingBlobStore(FileBlobStore(data), key)
            assertTrue(encrypted.write(PersonalVpnRendezvousBroker.REGISTRY_KEY, ByteArray(5)).isSuccess)
            assertFalse(PersonalVpnRendezvousBrokerHost.open(root, key, clock).isSuccess)
            probe(root, true)
            assertEquals(5, encrypted.read(PersonalVpnRendezvousBroker.REGISTRY_KEY).valueOrNull()?.size)
        } finally { root.deleteRecursively() }
    }

    private fun probe(root: File, expected: Boolean) {
        val cp = listOf(PersonalVpnBrokerLeaseProbe::class.java, Unit::class.java)
            .map { File(it.protectionDomain.codeSource.location.toURI()).path }
            .distinct().joinToString(File.pathSeparator)
        val bin = File(System.getProperty("java.home"), "bin")
        val java = File(bin, if (File.separatorChar == '\\') "java.exe" else "java")
        val child = ProcessBuilder(
            java.path, "-cp", cp, PersonalVpnBrokerLeaseProbe::class.java.name,
            File(root, PersonalVpnRendezvousBrokerHost.LOCK_FILE).path, expected.toString(),
        ).redirectError(ProcessBuilder.Redirect.INHERIT).start()
        try {
            assertTrue(child.waitFor(10, TimeUnit.SECONDS))
            assertEquals(0, child.exitValue())
        } finally {
            if (child.isAlive) {
                child.destroyForcibly()
                child.waitFor(5, TimeUnit.SECONDS)
            }
        }
    }
}

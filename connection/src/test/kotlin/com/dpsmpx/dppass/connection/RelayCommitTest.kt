package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.Quarantine
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.runBlocking
import java.io.File
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue
import kotlin.test.fail

/** D-220. На стороне гостя проверяем список после повторного открытия и фактические запуски. */
class RelayCommitTest {
    private val raw = InMemoryBlobStore()
    private val clock = ManualClock(42)
    private var fault = ""
    private var blocked = false
    private val disk = object : BlobStore by raw {
        override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
            if (key != RelayStore.KEY) return raw.write(key, bytes)
            if (fault == "drop") return Outcome.Success(Unit)
            if (fault != "fail") check(raw.write(key, bytes).isSuccess)
            if (fault == "unreadable") blocked = true
            return if (fault.startsWith("fail")) Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test") else Outcome.Success(Unit)
        }

        override fun read(key: String): Outcome<ByteArray?> =
            if (blocked) Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test") else raw.read(key)
    }
    private val engine = MockProxyEngine()
    private val core = DPpassCore(MockBackendCompiler(), engine, disk, clock, "com.dpsmpx.dppass", PlatformTraits(true))
    private fun open() = RelayService(RelayStore(disk, Quarantine(disk, clock)), clock)
    private fun key(n: Int) = Base64.getEncoder().encodeToString(ByteArray(32) { n.toByte() })
    private val draft = RelayDraft("test", "", 21234, key(1), key(2))
    private val gateway = IpAddress.parseV4("192.168.1.1")!!

    @Test
    fun onlyAbsentSelectionPermitsOrdinaryRoute() {
        blocked = true
        assertEquals(Outcome.Success(null), core.relays.resolve(null))
        assertEquals(DiagCode.STORAGE_READ_FAILED, core.relays.resolve("0123456789ab").errors.single().code)
        blocked = false
        assertEquals(DiagCode.RELAY_NOT_FOUND, core.relays.resolve("0123456789ab").errors.single().code)
        val device = core.relays.add(draft).valueOrNull()!!
        assertEquals(device, core.relays.resolve(device.id).valueOrNull())
        assertIs<Outcome.Failure>(core.relays.resolve(device.id, recovering = true))
    }

    @Test
    fun newPasswordCannotBeUsedUntilConfirmed() = runBlocking {
        val device = core.relays.add(draft).valueOrNull()!!
        fault = "unreadable"
        assertIs<Outcome.Failure>(core.relays.add(draft.copy(password = key(3))))
        refused(device, gateway, DiagCode.STORAGE_READ_FAILED)
        blocked = false
        refused(device, gateway, DiagCode.RELAY_NOT_FOUND)
        assertEquals(open().find(device.id), core.relays.find(device.id))
    }

    @Test
    fun failedQuarantineReplacementDoesNotPublishEmptyList() {
        val bytes = "broken".encodeToByteArray()
        raw.write(RelayStore.KEY, bytes)
        fault = "drop"
        assertIs<Outcome.Failure>(core.relays.list())
        assertTrue(bytes.contentEquals(raw.read(RelayStore.KEY).valueOrNull()))
        fault = "fail_after"
        val result = core.relays.list()
        assertEquals(emptyList(), result.valueOrNull())
        assertEquals(listOf(DiagCode.STORAGE_CORRUPTED, DiagCode.STORAGE_WRITE_FAILED), result.diagnostics.map { it.code })
    }

    @Test
    fun changesDuringLookupCancelBothDirections() {
        val device = core.relays.add(draft).valueOrNull()!!
        assertEquals(null, core.relays.selectionProblem(device.id, device))
        assertEquals(null, core.relays.selectionProblem(null, null))
        assertEquals(DiagCode.RELAY_NOT_FOUND, core.relays.selectionProblem(null, device)?.code)
        assertEquals(DiagCode.RELAY_NOT_FOUND, core.relays.selectionProblem(device.id, null)?.code)
        assertEquals(DiagCode.RELAY_NOT_FOUND, core.relays.selectionProblem("another", device)?.code)
    }

    @Test
    fun failedRenamePreservesOriginalName() {
        val device = core.relays.add(draft).valueOrNull()!!
        fault = "drop"
        assertIs<Outcome.Failure>(core.relays.rename(device.id, "renamed"))
        assertEquals(device, core.relays.find(device.id))
        assertEquals(device, open().find(device.id))
    }

    @Test
    fun missingWriteCannotAnnouncePairing() {
        fault = "drop"
        assertIs<Outcome.Failure>(core.relays.add(draft))
        assertEquals(emptyList(), core.relays.list().valueOrNull())
    }

    @Test
    fun removalFollowsDiskAndInvalidatesCacheOnUncertainResult() {
        val cases = File(System.getProperty("dppass.repoRoot"), "tests/data/storage/relay-commit.tsv")
        for (row in cases.readLines().drop(1)) {
            val (mode, confirmed, removed) = row.split('\t')
            val service = open()
            val device = service.add(draft).valueOrNull()!!
            fault = mode
            val result = service.remove(device.id)
            assertEquals(confirmed.toBooleanStrict(), result.isSuccess, mode)
            if (result.isSuccess) assertEquals(DiagCode.STORAGE_WRITE_FAILED, result.diagnostics.single().code)
            if (blocked) assertIs<Outcome.Failure>(service.list())
            blocked = false
            fault = ""
            assertEquals(removed.toBooleanStrict(), service.find(device.id) == null, mode)
            assertEquals(open().list().valueOrNull(), service.list().valueOrNull())
        }
    }

    @Test
    fun concurrentAddsCannotLoseAnotherDevice() {
        val service = open()
        val pool = Executors.newFixedThreadPool(8)
        val ready = CountDownLatch(8)
        try {
            val jobs = List(8) { i ->
                pool.submit<RelayDevice> {
                    ready.countDown()
                    check(ready.await(5, TimeUnit.SECONDS))
                    service.add(draft.copy(port = draft.port + i)).valueOrNull()!!
                }
            }
            val added = jobs.map { it.get(5, TimeUnit.SECONDS) }.toSet()
            assertEquals(added, open().list().valueOrNull()!!.toSet())
            assertEquals(added, service.list().valueOrNull()!!.toSet())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun equivalentServerKeyUpdatesOneDevice() {
        val first = core.relays.add(draft).valueOrNull()!!
        val next = core.relays.add(draft.copy(user = key(1).trimEnd('='), password = key(3))).valueOrNull()!!
        assertEquals(first.id, next.id)
        assertEquals(listOf(next), open().list().valueOrNull())
    }

    @Test
    fun sameKeyInBothRolesCannotBeImported() {
        val repeated = key(1).trimEnd('=')
        val link = RelayLink(gateway, draft.port, key(1), repeated, null)
        assertIs<Outcome.Failure>(RelayLink.parse(link.format()))
        val result = core.relays.add(draft.copy(password = repeated))
        assertEquals(DiagCode.PASSWORD_FORMAT_INVALID, result.errors.single().code)
        assertFalse(repeated in result.toString())
    }

    @Test
    fun invalidSavedKeysGoToQuarantine() {
        val paired = core.relays.add(draft).valueOrNull()!!
        val invalid = paired.copy(password = Secret(key(1).trimEnd('=')))
        val bytes = RelayCodec.write(listOf(invalid)).encodeToByteArray()
        raw.write(RelayStore.KEY, bytes)
        val result = open().list()
        assertEquals(emptyList(), result.valueOrNull())
        assertEquals(DiagCode.STORAGE_CORRUPTED, result.diagnostics.single().code)
        val archived = Quarantine(raw, clock).list().valueOrNull()!!.single()
        assertTrue(bytes.contentEquals(raw.read("$archived.data").valueOrNull()))
    }

    @Test
    fun removedDeviceCannotStartAfterLookup() = runBlocking {
        val device = core.relays.add(draft).valueOrNull()!!
        check(core.relays.remove(device.id).isSuccess)
        refused(device, gateway, DiagCode.RELAY_NOT_FOUND)
    }

    @Test
    fun changedGuestKeyInvalidatesPendingAttempt() = runBlocking {
        val device = core.relays.add(draft).valueOrNull()!!
        check(core.relays.add(draft.copy(password = key(3))).isSuccess)
        refused(device, gateway, DiagCode.RELAY_NOT_FOUND)
    }

    @Test
    fun fixedDeviceCannotUseAnotherPrivateAddress() = runBlocking {
        val device = core.relays.add(draft.copy(address = "192.168.1.2")).valueOrNull()!!
        refused(device, gateway, DiagCode.RELAY_ADDRESS_NOT_LOCAL)
    }

    @Test
    fun automaticGatewayCannotUsePublicAddress() = runBlocking {
        val device = core.relays.add(draft).valueOrNull()!!
        refused(device, IpAddress.parseV4("203.0.113.1")!!, DiagCode.RELAY_ADDRESS_NOT_LOCAL)
    }

    private suspend fun refused(device: RelayDevice, at: IpAddress, code: DiagCode) {
        val report = core.connectVia(device, at, { _, _ -> fail("не должно быть пробы") }, null) {}
        assertEquals(code, assertIs<ConnectionReport.Failed>(report).reason.code)
        assertTrue(report.attempts.isEmpty())
        assertTrue(engine.startedProfiles.isEmpty())
    }
}

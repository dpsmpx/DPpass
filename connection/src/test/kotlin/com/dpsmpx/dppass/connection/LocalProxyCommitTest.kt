package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.Quarantine
import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** D-219. Решение о запуске без TUN и данные входа должны переживать повторное открытие. */
class LocalProxyCommitTest {
    private val raw = InMemoryBlobStore()
    private var fault = ""
    private var blocked = false
    private val disk = object : BlobStore by raw {
        override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
            if (key != LocalProxyStore.KEY) return raw.write(key, bytes)
            if (fault == "drop") return Outcome.Success(Unit)
            if (fault != "fail") check(raw.write(key, bytes).isSuccess)
            if (fault == "unreadable") blocked = true
            return if (fault.startsWith("fail")) Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test") else Outcome.Success(Unit)
        }

        override fun read(key: String): Outcome<ByteArray?> =
            if (blocked) Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test") else raw.read(key)
    }
    private val quarantine = Quarantine(disk, ManualClock(42))
    private fun open(free: (Int) -> Boolean = { true }) = LocalProxyService(LocalProxyStore(disk, quarantine), isFree = free)

    @Test
    fun lostFirstWriteCannotPopulateCache() {
        val service = open()
        fault = "drop"
        assertIs<Outcome.Failure>(service.current())
        fault = ""
        val actual = service.current().valueOrNull()!!
        assertFalse(actual.enabled)
        assertEquals(actual, open().current().valueOrNull())
    }

    @Test
    fun disablingUsesPersistedModeEvenIfStatusDisagrees() {
        val cases = File(System.getProperty("dppass.repoRoot"), "tests/data/storage/local-proxy-commit.tsv")
        for (row in cases.readLines().drop(1)) {
            val (mode, confirmed, enabled) = row.split('\t')
            val service = open()
            check(service.setEnabled(true).isSuccess)
            fault = mode
            val result = service.setEnabled(false)
            assertEquals(confirmed.toBooleanStrict(), result.isSuccess, mode)
            if (result.isSuccess) assertEquals(DiagCode.STORAGE_WRITE_FAILED, result.diagnostics.single().code)
            if (blocked) assertIs<Outcome.Failure>(service.prepare())
            blocked = false
            fault = ""
            assertEquals(enabled.toBooleanStrict(), service.enabled(), mode)
            assertEquals(open().current().valueOrNull(), service.current().valueOrNull(), mode)
        }
    }

    @Test
    fun unconfirmedPasswordMustNotReuseOldCredentials() {
        val service = open()
        val before = service.setEnabled(true).valueOrNull()!!
        fault = "unreadable"
        assertIs<Outcome.Failure>(service.regenerate())
        assertFalse(service.owns(before))
        assertIs<Outcome.Failure>(service.prepare())
        blocked = false
        val persisted = open().current().valueOrNull()!!
        assertNotEquals(before.password, persisted.password)
        assertEquals(persisted.spec(), service.prepare().valueOrNull())
    }

    @Test
    fun lostPortChangeNeverReturnsListener() {
        var probes = 0
        val service = open { ++probes > 1 }
        val on = service.setEnabled(true).valueOrNull()!!
        fault = "drop"
        assertIs<Outcome.Failure>(service.prepare())
        assertEquals(on, open().current().valueOrNull())
    }

    @Test
    fun confirmedPortChangeKeepsBothDiagnostics() {
        var probes = 0
        val service = open { ++probes > 1 }
        check(service.setEnabled(true).isSuccess)
        fault = "fail_after"
        val result = service.prepare()
        assertTrue(result.isSuccess)
        assertEquals(open().current().valueOrNull()!!.spec(), result.valueOrNull())
        assertEquals(listOf(DiagCode.STORAGE_WRITE_FAILED, DiagCode.LOCAL_PROXY_PORT_CHANGED), result.diagnostics.map { it.code })
    }

    @Test
    fun disablingWhileCheckingPortCancelsPreparation() = race(false)

    @Test
    fun rotatingWhileCheckingReplacementCannotOverwriteNewPort() = race(true)

    private fun race(replace: Boolean) {
        val entered = CountDownLatch(1)
        val resume = CountDownLatch(1)
        var probes = 0
        val service = open {
            if (replace && ++probes == 1) return@open false
            entered.countDown()
            check(resume.await(10, TimeUnit.SECONDS))
            true
        }
        check(service.setEnabled(true).isSuccess)
        val worker = Executors.newSingleThreadExecutor()
        try {
            val attempt = worker.submit<Outcome<*>> { service.prepare() }
            assertTrue(entered.await(5, TimeUnit.SECONDS))
            val latest = (if (replace) service.regenerate() else service.setEnabled(false)).valueOrNull()!!
            resume.countDown()
            val result = assertIs<Outcome.Failure>(attempt.get(5, TimeUnit.SECONDS))
            assertEquals(DiagCode.LOCAL_PROXY_UNAVAILABLE, result.errors.single().code)
            assertEquals(latest, open().current().valueOrNull())
        } finally {
            resume.countDown()
            worker.shutdownNow()
        }
    }

    @Test
    fun reEnablingSameSettingsCannotReviveOldProbe() {
        lateinit var service: LocalProxyService
        service = open {
            check(service.setEnabled(false).isSuccess)
            check(service.setEnabled(true).isSuccess)
            true
        }
        val on = service.setEnabled(true).valueOrNull()!!
        assertIs<Outcome.Failure>(service.prepare())
        assertEquals(on, open().current().valueOrNull())
    }

    @Test
    fun concurrentFirstReadsPublishOnePassword() {
        val service = open()
        val pool = Executors.newFixedThreadPool(4)
        val ready = CountDownLatch(4)
        try {
            val readers = List(4) {
                pool.submit<LocalProxySettings> {
                    ready.countDown()
                    check(ready.await(5, TimeUnit.SECONDS))
                    service.current().valueOrNull()!!
                }
            }
            val results = readers.map { it.get(5, TimeUnit.SECONDS) }
            assertEquals(listOf(open().current().valueOrNull()!!), results.distinct())
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun invalidLengthsAndUriDelimitersNeverReachListener() {
        val on = LocalProxySettings.generate().copy(enabled = true)
        val invalid = listOf(
            on.copy(user = Secret("abcdefgh")),
            on.copy(password = Secret("a".repeat(20))),
            on.copy(password = Secret("a".repeat(43) + ":")),
            on.copy(password = Secret("a".repeat(45))),
        )
        for (settings in invalid) {
            assertIs<Outcome.Failure>(LocalProxyCodec.read(LocalProxyCodec.write(settings)))
            assertIs<Outcome.Failure>(LocalProxyStore(disk, quarantine).save(settings))
        }
        assertTrue(raw.rawSnapshot().isEmpty())
    }

    @Test
    fun legacyCredentialsRemainValid() {
        val old = LocalProxySettings(true, 21234, Secret("abcdefgh"), Secret("abcdefghijkmnpqrstuv"))
        assertTrue(LocalProxyStore(disk, quarantine).save(old).isSuccess)
        assertEquals(old, open().current().valueOrNull())
    }

    @Test
    fun invalidCredentialsAreQuarantinedAndDisabled() {
        val on = LocalProxySettings.generate().copy(enabled = true)
        val invalid = on.copy(user = Secret("@".repeat(44)))
        val bytes = LocalProxyCodec.write(invalid).encodeToByteArray()
        raw.write(LocalProxyStore.KEY, bytes)
        val result = open().current()
        assertFalse(result.valueOrNull()!!.enabled)
        assertEquals(DiagCode.STORAGE_CORRUPTED, result.diagnostics.single().code)
        val archived = quarantine.list().valueOrNull()!!.single()
        assertTrue(bytes.contentEquals(raw.read("$archived.data").valueOrNull()))
        assertIs<Outcome.Failure>(LocalProxyStore(disk, quarantine).save(invalid))
    }
}

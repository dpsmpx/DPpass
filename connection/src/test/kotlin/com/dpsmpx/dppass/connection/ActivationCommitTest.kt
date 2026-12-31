package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.FileBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import com.dpsmpx.dppass.storage.Quarantine
import kotlinx.coroutines.runBlocking
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** D-216. Ответ об отдельной записи активации может разойтись с результатом на диске. */
class ActivationCommitTest {
    private val clock = ManualClock(42)
    private val raw = InMemoryBlobStore()
    private val reason = Diagnostic.error(DiagCode.PAYLOAD_STALLED, "test")
    private var fault = ""
    private var writes = 0
    private var unavailable = false
    private val disk = object : BlobStore by raw {
        override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
            if (key != ActivationStore.KEY) return raw.write(key, bytes)
            writes++
            if (fault == "drop") return Outcome.Success(Unit)
            if (fault != "fail") check(raw.write(key, bytes).isSuccess)
            if (fault == "unreadable") unavailable = true
            return when (fault) {
                "fail", "fail_after" -> Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test")
                else -> Outcome.Success(Unit)
            }
        }

        override fun read(key: String): Outcome<ByteArray?> =
            if (unavailable && key == ActivationStore.KEY) {
                Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test")
            } else {
                raw.read(key)
            }
    }

    private fun service(blobs: BlobStore = disk) =
        ActivationService(MockBackendCompiler(), MockProxyEngine(), ActivationStore(blobs, Quarantine(blobs, clock)), clock)

    private fun reopened(): ActivationState = service().also { assertTrue(it.restore().isEmpty()) }.state

    private suspend fun seeded(): ActivationService = service().also {
        assertIs<ActivationResult.Activated>(it.activate(ir("valid-minimal.json"), "test", "one"))
        assertIs<ActivationResult.Activated>(it.activate(ir("valid-multi.json"), "test", "two"))
    }

    private fun checkWarning(notes: List<Diagnostic>) {
        val warning = notes.single { it.code == DiagCode.STORAGE_WRITE_FAILED }
        assertTrue(!warning.isError)
        assertEquals(DiagCode.STORAGE_WRITE_FAILED, warning.causes.single().code)
    }

    @Test
    fun activationFollowsStoredBytesEvenWhenWriteStatusIsWrong() = runBlocking {
        val service = seeded()
        val cases = File(System.getProperty("dppass.repoRoot"), "tests/data/storage/activation-commit.tsv")
        for (row in cases.readLines().drop(1)) {
            val (mode, expected) = row.split('\t')
            fault = mode
            val before = service.state
            val result = service.activate(ir("valid-minimal.json"), "test", mode)
            if (expected == "new") {
                checkWarning(assertIs<ActivationResult.Activated>(result).diagnostics)
                assertEquals(mode, service.state.active?.sourceChecksum)
                assertEquals(before.active?.revision, service.state.previous?.revision)
            } else {
                assertEquals(ActivationStep.COMMIT, assertIs<ActivationResult.Rejected>(result).record.failedStep)
                assertEquals(before, service.state)
            }
            assertEquals(service.state, reopened())
        }
    }

    @Test
    fun droppedFirstActivationDoesNotCreateARevision() = runBlocking {
        fault = "drop"
        val service = service()
        assertIs<ActivationResult.Rejected>(service.activate(ir("valid-minimal.json"), "test", "one"))
        assertEquals(ActivationState.EMPTY, service.state)
        assertNull(raw.read(ActivationStore.KEY).valueOrNull())
    }

    @Test
    fun failedVerificationRequiresRereadBeforeNextMutation() = runBlocking {
        val service = seeded()
        val before = service.state
        fault = "unreadable"
        val result = service.activate(ir("valid-minimal.json"), "test", "three")
        assertEquals(DiagCode.STORAGE_READ_FAILED, assertIs<ActivationResult.Rejected>(result).diagnostics.single().code)
        assertSame(before, service.state)
        fault = ""
        assertIs<Outcome.Failure>(service.rollback(reason))
        assertEquals(3, writes)
        unavailable = false
        assertIs<ActivationResult.Activated>(service.activate(ir("valid-multi.json"), "test", "four"))
        assertEquals(4L, service.state.active?.revision)
        assertEquals("three", service.state.previous?.sourceChecksum)
        assertEquals(service.state, reopened())
    }

    @Test
    fun staleExpectedStateCannotReplaceUnconfirmedRevision() = runBlocking {
        val service = seeded()
        val before = service.state
        fault = "unreadable"
        assertIs<ActivationResult.Rejected>(service.activate(ir("valid-minimal.json"), "test", "three"))
        assertSame(before, service.state)
        fault = ""
        unavailable = false
        assertIs<ActivationResult.Rejected>(service.activate(ir("valid-multi.json"), "test", "late", expectedState = before))
        assertEquals("three", service.state.active?.sourceChecksum)
        assertEquals(3, writes)
    }

    @Test
    fun droppedRollbackPreservesTargetForRetry() = runBlocking {
        val service = seeded()
        val before = service.state
        fault = "drop"
        assertIs<Outcome.Failure>(service.rollback(reason))
        assertSame(before, service.state)
        assertEquals(before, reopened())
        fault = ""
        assertTrue(service.rollback(reason).isSuccess)
        assertEquals("one", service.state.active?.sourceChecksum)
        assertEquals(service.state, reopened())
    }

    @Test
    fun confirmedRollbackReportsBothWarnings() = runBlocking {
        val service = seeded()
        fault = "fail_after"
        val result = service.rollback(reason)
        assertTrue(result.isSuccess)
        checkWarning(result.diagnostics)
        assertTrue(result.diagnostics.any { it.code == DiagCode.ROLLED_BACK_TO_LAST_KNOWN_GOOD })
        assertNull(service.state.previous)
        assertEquals(service.state, reopened())
    }

    @Test
    fun unconfirmedRollbackIsNotRepeatedAfterRecovery() = runBlocking {
        val service = seeded()
        fault = "unreadable"
        assertIs<Outcome.Failure>(service.rollback(reason))
        unavailable = false
        fault = ""
        assertEquals(DiagCode.NOTHING_TO_ROLL_BACK, service.rollback(reason).errors.single().code)
        assertEquals(3, writes)
        assertEquals(service.state, reopened())
    }

    @Test
    fun droppedHistoryReportsStorageIssueAlongsideOriginalRejection() = runBlocking {
        val service = seeded()
        val before = service.state
        fault = "drop"
        val result = service.activate(ir("valid-minimal.json"), "test", "bad", preCheck = { _, _ -> Outcome.failure(reason) })
        assertEquals(ActivationStep.HEALTH_CHECK, assertIs<ActivationResult.Rejected>(result).record.failedStep)
        assertEquals(reason, result.diagnostics.first().causes.single())
        checkWarning(result.diagnostics)
        assertSame(before, service.state)
        assertEquals(before, reopened())
    }

    @Test
    fun confirmedHistoryKeepsRejectionAndStorageWarning() = runBlocking {
        val service = seeded()
        fault = "fail_after"
        val result = service.activate(ir("valid-minimal.json"), "test", "bad", preCheck = { _, _ -> Outcome.failure(reason) })
        checkWarning(assertIs<ActivationResult.Rejected>(result).diagnostics)
        assertEquals(result.record, service.state.history.last())
        assertEquals("two", service.state.active?.sourceChecksum)
        assertEquals(service.state, reopened())
    }

    @Test
    fun encryptedStateCanBeReopenedAndRolledBackAfterLateWriteError() = runBlocking {
        val root = Files.createTempDirectory("dppass-activation").toFile()
        try {
            val key = KeyProvider { Outcome.Success(ByteArray(32) { it.toByte() }) }
            fun open() = service(EncryptingBlobStore(FileBlobStore(root), key))
            val files = FileBlobStore(root)
            val faulty = object : BlobStore by files {
                override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
                    val written = files.write(key, bytes)
                    return if (key == ActivationStore.KEY && written.isSuccess) {
                        Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test")
                    } else {
                        written
                    }
                }
            }
            val first = open()
            assertIs<ActivationResult.Activated>(first.activate(ir("valid-minimal.json"), "test", "one"))
            val second = service(EncryptingBlobStore(faulty, key))
            val result = second.activate(ir("valid-multi.json"), "test", "two")
            checkWarning(assertIs<ActivationResult.Activated>(result).diagnostics)
            val restarted = open()
            assertTrue(restarted.restore().isEmpty())
            assertEquals(second.state, restarted.state)
            assertTrue(restarted.rollback(reason).isSuccess)
            val final = open()
            assertTrue(final.restore().isEmpty())
            assertEquals("one", final.state.active?.sourceChecksum)
            assertNull(final.state.previous)
        } finally {
            root.deleteRecursively()
        }
    }
}

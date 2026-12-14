package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.Quarantine
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ActivationRecoveryTest {
    private val clock = ManualClock(42)
    private val blobs = InMemoryBlobStore()
    private val quarantine = Quarantine(blobs, clock)
    private val store = ActivationStore(blobs, quarantine)
    private val missing = File(System.getProperty("dppass.repoRoot"), "tests/data/storage/activation-missing-config.json").readBytes()

    private fun assertQuarantined(bytes: ByteArray, path: String) {
        assertTrue(blobs.write(ActivationStore.KEY, bytes).isSuccess)
        val before = quarantine.list().valueOrNull()!!.toSet()
        assertIs<Outcome.Failure>(store.loadForPortable())
        assertEquals(before, quarantine.list().valueOrNull()!!.toSet())
        val result = store.load()
        assertEquals(ActivationState.EMPTY, result.valueOrNull())
        val warning = result.diagnostics.single()
        assertEquals(DiagCode.STORAGE_CORRUPTED, warning.code)
        assertEquals(path, warning.causes.single().path)
        val key = (quarantine.list().valueOrNull()!!.toSet() - before).single()
        assertContentEquals(bytes, blobs.read("$key.data").valueOrNull())
        assertContentEquals(bytes, blobs.read(ActivationStore.KEY).valueOrNull())
    }

    @Test
    fun revisionWithoutDocumentIsNeverActive() {
        assertQuarantined(missing, "$.active_config")
    }

    @Test
    fun pairsAndRolesAreCheckedBeforePublishingState() = runBlocking {
        val service = ActivationService(MockBackendCompiler(), MockProxyEngine(), store, clock)
        assertIs<ActivationResult.Activated>(service.activate(ir("valid-minimal.json"), "test", "one"))
        assertIs<ActivationResult.Activated>(service.activate(ir("valid-multi.json"), "test", "two"))
        val bytes = blobs.read(ActivationStore.KEY).valueOrNull()!!
        val root = Json.parse(bytes.decodeToString()) as JsonObject
        fun changed(field: String, replacement: JsonValue?) {
            val fields = if (replacement == null) root.fields - field else root.fields + (field to replacement)
            assertQuarantined(Json.write(JsonObject(fields)).encodeToByteArray(), "$.$field")
        }
        for (field in listOf("active", "active_config", "previous", "previous_config")) changed(field, null)
        changed("active_config", JsonString("broken"))
        changed("previous_config", Json.num(1))
        changed("active", root["previous"])
        changed("previous", root["active"])
        val noActive = JsonObject(root.fields - "active" - "active_config")
        assertQuarantined(Json.write(noActive).encodeToByteArray(), "$.previous")
        val invalid = bytes.copyOf()
        invalid[bytes.decodeToString().substringBefore("\"test\"").encodeToByteArray().size + 1] = 0xff.toByte()
        assertQuarantined(invalid, "$")
    }

    @Test
    fun failedBookVerificationAfterUndoDoesNotPublishNewActivation() = runBlocking {
        var failVerification = false
        var reads = 0
        val faulty = object : BlobStore by blobs {
            override fun read(key: String): Outcome<ByteArray?> =
                if (key == SubscriptionBook.KEY && failVerification && ++reads == 2) {
                    Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test")
                } else {
                    blobs.read(key)
                }
        }
        val service = ActivationService(MockBackendCompiler(), MockProxyEngine(), ActivationStore(faulty, quarantine), clock)
        assertIs<ActivationResult.Activated>(service.activate(ir("valid-minimal.json"), "test", "one"))
        val before = service.state
        val result = service.activate(
            ir("valid-multi.json"), "test", "two",
            relatedBookBytes = byteArrayOf(2),
            relatedCommit = {
                failVerification = true
                Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test")
            },
        )
        assertIs<ActivationResult.Rejected>(result)
        assertEquals(before, service.state)
        assertNotNull(blobs.read(SubscriptionCommitJournal.KEY).valueOrNull())
        assertTrue(service.restore().none { it.isError })
        assertEquals(before, service.state)
        assertNull(blobs.read(SubscriptionCommitJournal.KEY).valueOrNull())
    }

    @Test
    fun incompleteQuarantineBlocksSubsequentActivation() = runBlocking {
        blobs.write(ActivationStore.KEY, missing)
        val faulty = object : BlobStore by blobs {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                blobs.write(key, if (key.endsWith(".reason")) byteArrayOf(0) else bytes)
        }
        val service = ActivationService(MockBackendCompiler(), MockProxyEngine(), ActivationStore(faulty, Quarantine(faulty, clock)), clock)
        assertTrue(service.restore().any { it.isError })
        assertIs<ActivationResult.Rejected>(service.activate(ir("valid-minimal.json"), "test", "new"))
        assertContentEquals(missing, blobs.read(ActivationStore.KEY).valueOrNull())
    }
}

package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import java.nio.file.Files
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class StorageTest {
    @Test
    fun concurrentWritersUseIndependentTemporaryFiles() {
        val dir = Files.createTempDirectory("dppass-store-race").toFile()
        try {
            val start = java.util.concurrent.CountDownLatch(1)
            val pool = java.util.concurrent.Executors.newFixedThreadPool(4)
            try {
                val jobs = (1..4).map { n ->
                    pool.submit<Boolean> {
                        start.await()
                        val store = FileBlobStore(dir)
                        (1..30).all { store.write("shared/key", ByteArray(8192) { n.toByte() }) is Outcome.Success }
                    }
                }
                start.countDown()
                assertTrue(jobs.all { it.get() })
                val data = FileBlobStore(dir).read("shared/key").valueOrNull()!!
                assertEquals(8192, data.size)
                assertTrue(data.all { it == data[0] })
                assertFalse(dir.walkTopDown().any { it.name.endsWith(".tmp") })
            } finally {
                pool.shutdownNow()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun concurrentReaderSeesOnlyCompleteRecordsFromIndependentWriters() {
        val dir = Files.createTempDirectory("dppass-store-reader").toFile()
        val pool = java.util.concurrent.Executors.newFixedThreadPool(3)
        val start = java.util.concurrent.CountDownLatch(1)
        try {
            val seed = ByteArray(4096) { 1 }
            assertTrue(FileBlobStore(dir).write("shared/key", seed).isSuccess)
            val writers = (2..3).map { n ->
                pool.submit {
                    start.await()
                    val store = FileBlobStore(dir)
                    repeat(40) {
                        val outcome = store.write("shared/key", ByteArray(4096) { n.toByte() })
                        assertTrue(outcome.isSuccess, outcome.errors.toString())
                    }
                }
            }
            val reader = pool.submit {
                start.await()
                val store = FileBlobStore(dir)
                repeat(100) {
                    val result = store.read("shared/key")
                    assertTrue(result.isSuccess, result.errors.toString())
                    val data = checkNotNull(result.valueOrNull())
                    assertEquals(4096, data.size)
                    assertTrue(data.all { it == data[0] })
                    assertTrue(data[0].toInt() in 1..3)
                }
            }
            start.countDown()
            writers.forEach { it.get() }
            reader.get()
            assertFalse(dir.walkTopDown().any { it.name.endsWith(".tmp") })
        } finally {
            pool.shutdownNow()
            dir.deleteRecursively()
        }
    }

    private val key = KeyProvider { Outcome.Success(ByteArray(32) { it.toByte() }) }

    @Test
    fun fileStoreWritesAtomicallyAndReadsBack() {
        val dir = Files.createTempDirectory("dppass-store").toFile()
        val s = FileBlobStore(dir)
        assertTrue(s.write("activation/state", "v1".toByteArray()).isSuccess)
        assertTrue(s.write("activation/state", "v2".toByteArray()).isSuccess)
        assertContentEquals("v2".toByteArray(), s.read("activation/state").valueOrNull())
        assertEquals(listOf("activation/state"), s.keys("activation/").valueOrNull())
        assertFalse(dir.walkTopDown().any { it.name.endsWith(".tmp") }, "временный файл не должен оставаться")
        assertNull(s.read("missing/key").valueOrNull())
        dir.deleteRecursively()
    }

    @Test
    fun missingKeysRemainAbsentButNonRegularTargetsFail() {
        val dir = Files.createTempDirectory("dppass-store-invalid")
        try {
            val store = FileBlobStore(dir.toFile())
            assertTrue(store.read("missing/key").isSuccess)
            assertNull(store.read("missing/key").valueOrNull())
            assertTrue(store.delete("missing/key").isSuccess)
            Files.createDirectory(dir.resolve("directory"))
            assertEquals(DiagCode.STORAGE_READ_FAILED, store.read("directory").errors.single().code)
            assertEquals(DiagCode.STORAGE_WRITE_FAILED, store.delete("directory").errors.single().code)
            assertEquals(DiagCode.STORAGE_WRITE_FAILED, store.write("directory", byteArrayOf(1)).errors.single().code)
            assertTrue(Files.isDirectory(dir.resolve("directory")))
            Files.write(dir.resolve("file"), byteArrayOf(2))
            assertFalse(store.read("file/key").isSuccess)
            assertFalse(store.write("file/key", byteArrayOf(1)).isSuccess)
            assertFalse(store.delete("file/key").isSuccess)
            assertContentEquals(byteArrayOf(2), Files.readAllBytes(dir.resolve("file")))
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun wrongRootTypeIsNotAnEmptyStore() {
        val file = Files.createTempFile("dppass-root", ".bin")
        try {
            val store = FileBlobStore(file.toFile())
            assertFalse(store.keys("").isSuccess)
            assertTrue(StorageReset.hasData(store))
            assertFalse(store.read("key").isSuccess)
            assertFalse(store.write("key", byteArrayOf(1)).isSuccess)
            assertFalse(store.delete("key").isSuccess)
        } finally {
            Files.deleteIfExists(file)
        }
    }

    @Test
    fun linksInsideStoreCannotAccessOutsideRecords() {
        val dir = Files.createTempDirectory("dppass-store-links")
        val outside = Files.createTempDirectory("dppass-store-outside")
        try {
            val file = Files.write(outside.resolve("key"), byteArrayOf(9))
            try {
                Files.createSymbolicLink(dir.resolve("alias"), outside)
                Files.createSymbolicLink(dir.resolve("leaf"), file)
                Files.createSymbolicLink(dir.resolve("dangling"), outside.resolve("absent"))
            } catch (_: UnsupportedOperationException) {
                return
            } catch (_: java.io.IOException) {
                // Windows may disallow creation of symlinks for this user.
                if (System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) return
                throw AssertionError("could not create host symlinks")
            }
            val store = FileBlobStore(dir.toFile())
            for (key in listOf("alias/key", "leaf", "dangling")) {
                assertFalse(store.read(key).isSuccess)
                assertFalse(store.write(key, byteArrayOf(1)).isSuccess)
                assertFalse(store.delete(key).isSuccess)
            }
            assertFalse(store.keys("").isSuccess)
            assertTrue(StorageReset.hasData(store))
            assertContentEquals(byteArrayOf(9), Files.readAllBytes(file))
        } finally {
            // Never recursively traverse a link in test cleanup.
            for (name in listOf("alias", "leaf", "dangling")) Files.deleteIfExists(dir.resolve(name))
            dir.toFile().deleteRecursively()
            outside.toFile().deleteRecursively()
        }
    }

    @Test
    fun unknownVisibleRecordBlocksInventoryRatherThanHidingData() {
        val dir = Files.createTempDirectory("dppass-store-inventory").toFile()
        try {
            val store = FileBlobStore(dir)
            assertTrue(store.write("activation/state", byteArrayOf(1)).isSuccess)
            java.io.File(dir, ".state.tmp").writeBytes(byteArrayOf(2))
            assertEquals(listOf("activation/state"), store.keys("").valueOrNull())
            java.io.File(dir, "Unknown").writeBytes(byteArrayOf(3))
            assertFalse(store.keys("").isSuccess)
            assertTrue(StorageReset.hasData(store))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun badKeysAreRefused() {
        val s = InMemoryBlobStore()
        for (k in listOf("../etc/passwd", "/abs", "UPPER", "a//b", "")) {
            assertEquals(DiagCode.STORAGE_KEY_INVALID, s.write(k, ByteArray(1)).errors.single().code, k)
        }
    }

    @Test
    fun encryptedStoreHasNoPlaintextAndDetectsTampering() {
        val raw = InMemoryBlobStore()
        val enc = EncryptingBlobStore(raw, key)
        val secret = "vless-uuid 00000000-0000-4000-8000-000000000001"
        enc.write("activation/state", secret.toByteArray())
        val onDisk = raw.rawSnapshot().getValue("activation/state")
        assertFalse(String(onDisk, Charsets.ISO_8859_1).contains("00000000-0000"))
        assertEquals(secret, String(enc.read("activation/state").valueOrNull()!!))

        onDisk[onDisk.size - 1] = (onDisk[onDisk.size - 1].toInt() xor 1).toByte()
        raw.write("activation/state", onDisk)
        assertEquals(DiagCode.STORAGE_CORRUPTED, enc.read("activation/state").errors.single().code)
    }

    @Test
    fun recordCannotBeMovedUnderAnotherKey() {
        val raw = InMemoryBlobStore()
        val enc = EncryptingBlobStore(raw, key)
        enc.write("a/one", "x".toByteArray())
        raw.write("a/two", raw.rawSnapshot().getValue("a/one"))
        assertEquals(DiagCode.STORAGE_CORRUPTED, enc.read("a/two").errors.single().code)
    }

    @Test
    fun quarantineKeepsOriginalAndReason() {
        val store = InMemoryBlobStore()
        val q = Quarantine(store, ManualClock(5))
        val k = q.keep("activation", "broken".toByteArray(), Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "bad"))
        assertEquals<List<String>?>(listOf(k.valueOrNull()!!), q.list().valueOrNull())
        assertContentEquals("broken".toByteArray(), store.read("${k.valueOrNull()}.data").valueOrNull())
    }
}

/** Ключ-обёртка для тестов: AES-GCM в памяти вместо Keystore, с отказами по заказу. */
private class FakeKeyWrapper : KeyWrapper {
    var kek: SecretKey? = null
    var fault: Exception? = null
    var creates = 0

    override fun exists(): Boolean {
        fault?.let { throw it }
        return kek != null
    }

    override fun create() {
        fault?.let { throw it }
        if (kek == null) {
            creates++
            kek = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
        }
    }

    override fun wrap(plain: ByteArray): ByteArray {
        fault?.let { throw it }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, kek)
        return c.iv + c.doFinal(plain)
    }

    override fun unwrap(sealed: ByteArray): ByteArray {
        fault?.let { throw it }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, kek, GCMParameterSpec(128, sealed, 0, 12))
        return c.doFinal(sealed, 12, sealed.size - 12)
    }
}

/** Хранилище, запись в которое можно временно «сломать». */
private class FailingWrites(private val inner: BlobStore) : BlobStore by inner {
    var fail = false

    override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
        if (fail) Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "запись «$key» не прошла") else inner.write(key, bytes)
}

/** Ключ данных хранилища (D-19): отказы — свои коды, а не «порча записи»; ничего не теряется молча. */
class DataKeyTest {
    private val wrapper = FakeKeyWrapper()
    private val keys = InMemoryBlobStore()
    private val data = InMemoryBlobStore()
    private fun provider(store: BlobStore = keys) = WrappedKeyProvider(store, wrapper, data)

    @Test
    fun firstUseCreatesKeyOnceAndKeepsItOnlyWrapped() {
        val dir = Files.createTempDirectory("dppass-keys").toFile()
        val onDisk = FileBlobStore(dir)
        val k = provider(onDisk).key().valueOrNull()!!
        assertEquals(32, k.size)
        val sealed = onDisk.read(WrappedKeyProvider.KEY).valueOrNull()!!
        assertFalse(sealed.toList().windowed(32).any { it == k.toList() }, "на диске — только обёрнутый ключ")
        assertFalse(dir.walkTopDown().any { it.name.endsWith(".tmp") }, "ключ записан атомарно, без хвостов")
        assertContentEquals(k, provider(onDisk).key().valueOrNull(), "после перезапуска — тот же ключ")
        assertEquals(1, wrapper.creates)
        dir.deleteRecursively()
    }

    @Test
    fun failedInventoryIsRetryableAndCannotPromptForReset() {
        var unreadable = true
        val raw = object : BlobStore by data {
            override fun keys(prefix: String): Outcome<List<String>> =
                if (unreadable) Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test") else data.keys(prefix)
        }
        val provider = WrappedKeyProvider(keys, wrapper, raw)
        val problem = provider.key().errors.single()
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, problem.code)
        assertEquals(DiagCode.STORAGE_READ_FAILED, problem.causes.single().code)
        assertEquals(0, wrapper.creates)
        assertTrue(keys.rawSnapshot().isEmpty())
        unreadable = false
        assertTrue(provider.key().isSuccess)
        assertEquals(1, wrapper.creates)
    }

    @Test
    fun keystoreHiccupIsUnavailableNotCorruptionAndIsRetried() {
        EncryptingBlobStore(data, provider()).write("activation/state", "state".toByteArray())
        val sealed = keys.rawSnapshot().getValue(WrappedKeyProvider.KEY)
        val p = provider() // новый процесс: ключ не в памяти
        val enc = EncryptingBlobStore(data, p)
        wrapper.fault = IllegalStateException("Keystore занят")
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, enc.read("activation/state").errors.single().code)
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, enc.write("activation/next", "x".toByteArray()).errors.single().code)
        assertNull(data.rawSnapshot()["activation/next"], "без ключа ничего не записано")
        assertContentEquals(sealed, keys.rawSnapshot().getValue(WrappedKeyProvider.KEY), "обёрнутый ключ не тронут")
        wrapper.fault = null
        assertEquals("state", String(enc.read("activation/state").valueOrNull()!!), "отказ не запомнен: следующий вызов работает")
    }

    @Test
    fun lostOrDamagedKeyIsLostAndNoNewKeyReplacesIt() {
        provider().key()
        val sealed = keys.rawSnapshot().getValue(WrappedKeyProvider.KEY)
        val kek = wrapper.kek

        wrapper.kek = null // ключ Keystore утрачен
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, provider().key().errors.single().code)

        wrapper.kek = kek
        wrapper.fault = KeyWrapper.KeyLost("ключ Keystore необратимо недействителен")
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, provider().key().errors.single().code)
        wrapper.fault = null

        keys.write(WrappedKeyProvider.KEY, sealed.copyOf().also { it[it.size - 1] = (it[it.size - 1].toInt() xor 1).toByte() })
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, provider().key().errors.single().code)

        assertEquals(1, wrapper.creates, "новый ключ взамен утраченного молча не создаётся")
    }

    @Test
    fun missingWrappedKeyWithStoredDataIsLost() {
        data.write("activation/state", ByteArray(40))
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, provider().key().errors.single().code)
        assertTrue(keys.rawSnapshot().isEmpty(), "новый ключ не создан: записи стали бы нечитаемыми без следа")
        assertEquals(0, wrapper.creates)
    }

    @Test
    fun keyThatWasNotSavedIsNeverUsed() {
        val failing = FailingWrites(keys).apply { fail = true }
        val p = provider(failing)
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, p.key().errors.single().code)
        failing.fail = false
        val k = p.key().valueOrNull()!!
        assertContentEquals(k, provider().key().valueOrNull(), "используется только сохранённый ключ")
    }

    @Test
    fun acknowledgedButMissingEnvelopeCannotAuthorizeEncryptedWrite() {
        var discard = true
        val faulty = object : BlobStore by keys {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                if (discard) Outcome.Success(Unit) else keys.write(key, bytes)
        }
        val p = provider(faulty)
        val enc = EncryptingBlobStore(data, p)
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, enc.write("activation/state", byteArrayOf(9)).errors.single().code)
        assertTrue(data.rawSnapshot().isEmpty())
        assertNull(keys.read(WrappedKeyProvider.KEY).valueOrNull())
        discard = false
        assertTrue(enc.write("activation/state", byteArrayOf(9)).isSuccess)
        assertContentEquals(byteArrayOf(9), EncryptingBlobStore(data, provider()).read("activation/state").valueOrNull())
    }

    @Test
    fun corruptedEnvelopeReadbackCannotAuthorizeEncryptedWrite() {
        val faulty = object : BlobStore by keys {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                keys.write(key, bytes.copyOf().also { it[it.lastIndex] = (it.last().toInt() xor 1).toByte() })
        }
        val p = provider(faulty)
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, EncryptingBlobStore(data, p).write("activation/state", byteArrayOf(9)).errors.single().code)
        assertTrue(data.rawSnapshot().isEmpty())
        val damaged = keys.read(WrappedKeyProvider.KEY).valueOrNull()
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, p.key().errors.single().code)
        assertContentEquals(damaged, keys.read(WrappedKeyProvider.KEY).valueOrNull())
    }

    @Test
    fun transientEnvelopeReadbackFailureRetriesExistingKeyWithoutReplacement() {
        var written = false
        var inaccessible = true
        val faulty = object : BlobStore by keys {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
                written = true
                return keys.write(key, bytes)
            }

            override fun read(key: String): Outcome<ByteArray?> =
                if (written && inaccessible) Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test") else keys.read(key)
        }
        val p = provider(faulty)
        val enc = EncryptingBlobStore(data, p)
        val failure = enc.write("activation/state", byteArrayOf(9)).errors.single()
        assertEquals(DiagCode.STORAGE_DATA_KEY_UNAVAILABLE, failure.code)
        assertEquals(DiagCode.STORAGE_READ_FAILED, failure.causes.single().code)
        assertTrue(data.rawSnapshot().isEmpty())
        val original = keys.read(WrappedKeyProvider.KEY).valueOrNull()
        inaccessible = false
        assertTrue(enc.write("activation/state", byteArrayOf(9)).isSuccess)
        assertContentEquals(original, keys.read(WrappedKeyProvider.KEY).valueOrNull())
        assertContentEquals(byteArrayOf(9), EncryptingBlobStore(data, provider()).read("activation/state").valueOrNull())
    }

    @Test
    fun invalidUnwrappedKeyIsErasedAndNeverCached() {
        keys.write(WrappedKeyProvider.KEY, byteArrayOf(1))
        val invalid = ByteArray(31) { 7 }
        val malformed = object : KeyWrapper {
            override fun exists() = true
            override fun create() = error("unexpected create")
            override fun wrap(plain: ByteArray) = error("unexpected wrap")
            override fun unwrap(sealed: ByteArray) = invalid
        }
        val p = WrappedKeyProvider(keys, malformed, data)
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, p.key().errors.single().code)
        assertTrue(invalid.all { it == 0.toByte() })
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, p.key().errors.single().code)
    }

    @Test
    fun failedFileResetRetainsReadableCiphertextAndRetryCreatesCompleteSnapshot() {
        val dir = Files.createTempDirectory("dppass-store-recovery").toFile()
        try {
            val stateDir = dir.resolve("state")
            val keyDir = dir.resolve("keys")
            val raw = FileBlobStore(stateDir)
            val provider = WrappedKeyProvider(FileBlobStore(keyDir), wrapper, raw)
            val encrypted = EncryptingBlobStore(raw, provider)
            val records = mapOf("activation/state" to "version-1", "subscriptions/state" to "version-2")
            records.forEach { (key, value) -> assertTrue(encrypted.write(key, value.encodeToByteArray()).isSuccess) }

            // На месте последней копии каталог. Настоящий FileBlobStore откажет при попытке прочитать файл.
            assertTrue(stateDir.resolve("lost/42/subscriptions/state").mkdirs())
            val clock = ManualClock(42)
            assertFalse(StorageReset(raw, provider, clock, retireProvider = true).reset().isSuccess)
            assertFalse(encrypted.read("activation/state").isSuccess)

            fun assertReadable(path: String) {
                val files = FileBlobStore(stateDir.resolve(path))
                val fresh = WrappedKeyProvider(FileBlobStore(keyDir.resolve(path)), wrapper, files)
                val reopened = EncryptingBlobStore(files, fresh)
                for ((key, value) in records) {
                    assertContentEquals(value.encodeToByteArray(), reopened.read(key).valueOrNull())
                }
            }

            assertReadable("")
            val next = FileBlobStore(stateDir)
            val retry = WrappedKeyProvider(FileBlobStore(keyDir), wrapper, next)
            assertEquals("lost/42-1", StorageReset(next, retry, clock, retireProvider = true).reset().valueOrNull())
            assertReadable("lost/42-1")
            assertFalse(StorageReset.hasData(next))
            assertEquals(1, wrapper.creates)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun resetMovesEverythingAsideByteForByteAndStartsFresh() {
        val enc = EncryptingBlobStore(data, provider())
        enc.write("activation/state", "old".toByteArray())
        enc.write("quarantine/activation-1.data", "q".toByteArray())
        val records = data.rawSnapshot()
        val sealed = keys.rawSnapshot().getValue(WrappedKeyProvider.KEY)

        wrapper.kek = null // ключ утрачен: сохранённое не прочитать
        val p = provider()
        val after = EncryptingBlobStore(data, p)
        assertEquals(DiagCode.STORAGE_DATA_KEY_LOST, after.read("activation/state").errors.single().code)

        assertEquals("lost/42", StorageReset(data, p, ManualClock(42)).reset().valueOrNull())
        assertEquals(records.keys.map { "lost/42/$it" }.toSet(), data.rawSnapshot().keys)
        records.forEach { (k, v) -> assertContentEquals(v, data.rawSnapshot().getValue("lost/42/$k"), "отложено как есть: $k") }
        assertContentEquals(sealed, keys.rawSnapshot().getValue("lost/42/${WrappedKeyProvider.KEY}"))

        assertNull(after.read("activation/state").valueOrNull(), "начато с чистого")
        assertTrue(after.write("activation/state", "new".toByteArray()).isSuccess)
        assertEquals("new", String(after.read("activation/state").valueOrNull()!!))
        assertFalse(StorageReset.hasData(InMemoryBlobStore().apply { write("lost/1/a", ByteArray(1)) }), "отложенное — не данные")
    }
}

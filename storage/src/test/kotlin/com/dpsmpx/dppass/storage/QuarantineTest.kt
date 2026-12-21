package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class QuarantineTest {
    private val clock = ManualClock(42)
    private val blobs = InMemoryBlobStore()
    private val reason = Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "test")

    @Test
    fun concurrentCopiesAtSameTimeKeepDistinctOriginals() {
        val pool = Executors.newFixedThreadPool(4)
        val start = CountDownLatch(1)
        try {
            val writes = (1..12).map { n ->
                pool.submit<String> {
                    start.await()
                    Quarantine(blobs, clock).keep("activation", byteArrayOf(n.toByte()), reason).valueOrNull()!!
                }
            }
            start.countDown()
            val names = writes.map { it.get(10, TimeUnit.SECONDS) }
            assertEquals(12, names.toSet().size)
            names.forEachIndexed { index, name ->
                assertContentEquals(byteArrayOf((index + 1).toByte()), blobs.read("$name.data").valueOrNull())
                assertContentEquals(reason.render().encodeToByteArray(), blobs.read("$name.reason").valueOrNull())
            }
        } finally {
            pool.shutdownNow()
        }
    }

    @Test
    fun eitherPartOfEarlierAttemptReservesItsName() {
        blobs.write("quarantine/activation-42.data", byteArrayOf(1))
        blobs.write("quarantine/activation-42-1.reason", byteArrayOf(2))
        val kept = Quarantine(blobs, clock).keep("activation", byteArrayOf(3), reason)
        assertTrue(kept.isSuccess)
        assertContentEquals(byteArrayOf(1), blobs.read("quarantine/activation-42.data").valueOrNull())
        assertContentEquals(byteArrayOf(2), blobs.read("quarantine/activation-42-1.reason").valueOrNull())
    }

    @Test
    fun incompleteCopyIsNotReportedAsSaved() {
        val faulty = object : BlobStore by blobs {
            override fun write(key: String, bytes: ByteArray) = Outcome.Success(Unit)
        }
        assertFalse(Quarantine(faulty, clock).keep("activation", byteArrayOf(1), reason).isSuccess)
    }
}

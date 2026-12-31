package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.Zapret2NeuralModel.Kind
import org.json.JSONObject
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.ByteBuffer
import java.nio.file.Files
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36], manifest = Config.NONE)
class RootSocketModelLearningTest {
    private val epoch = RootSocketTrainingEpoch("0123456789abcdef0123456789abcdef", 7, "WIFI")

    @Test
    fun twoFamiliesAreConsumedOnceAfterSuccessfulCommit() {
        val base = byteArrayOf(1)
        val updated = byteArrayOf(2)
        val learner = RootSocketModelLearning(base)
        val data = line(4, entry(1, 1, "split", 15000), entry(2, 2, "pass", 17000)) +
            line(6, entry(1, 2, "split", 19000))
        var trained = 0
        var attempts = 0
        val train: (ByteArray, String, ByteArray) -> ByteArray = { model, network, batch ->
            assertContentEquals(base, model)
            assertEquals("WIFI", network)
            val bytes = ByteBuffer.wrap(batch)
            assertEquals(33, bytes.remaining())
            assertEquals(1, bytes.get().toInt())
            assertEquals(1, bytes.get().toInt())
            assertEquals(1, bytes.get().toInt())
            assertEquals(15000L, bytes.long)
            assertEquals(2, bytes.get().toInt())
            assertEquals(2, bytes.get().toInt())
            assertEquals(1, bytes.get().toInt())
            assertEquals(17000L, bytes.long)
            assertEquals(2, bytes.get().toInt())
            assertEquals(1, bytes.get().toInt())
            assertEquals(1, bytes.get().toInt())
            assertEquals(19000L, bytes.long)
            trained++
            updated
        }
        repeat(3) {
            learner.consume(epoch, data, train) { expected, snapshot ->
                assertContentEquals(base, expected)
                assertContentEquals(updated, snapshot)
                ++attempts == 2
            }
        }
        assertEquals(2, trained)
        assertEquals(2, attempts)
        assertFalse(learner.updateModel(updated.copyOf()))
        assertTrue(learner.updateModel(base))
    }

    @Test
    fun staleSnapshotsAndMalformedBatchesCannotTrain() {
        val learner = RootSocketModelLearning(byteArrayOf(1))
        val one = line(4, entry(1, 1, "split", 20000))
        fun consume(data: String, current: RootSocketTrainingEpoch = epoch) {
            learner.consume(current, data, { _, _, _ -> error("unexpected learning") }) { _, _ ->
                error("unexpected commit")
            }
        }
        consume(one, epoch.copy(generation = 8))
        consume(one, epoch.copy(network = "MOBILE"))
        consume(one, epoch.copy(session = "fedcba9876543210fedcba9876543210"))
        for (bad in listOf(
            one + one,
            one.replace("\"version\":2", "\"version\":2,\"version\":2"),
            one.replace("\"transport\":1", "\"transport\":\"1\""),
            one.replace("\"downstream_bytes\":20000", "\"downstream_bytes\":0"),
            one.replace("\"executor\":2", "\"executor\":1"),
            one.replace("\"split\"", "\"unknown\""),
            line(4, entry(2, 1, "split", 20000), entry(1, 1, "split", 20000)),
            one.trimEnd(),
        )) {
            assertFailsWith<IllegalArgumentException> { consume(bad) }
        }
    }

    @Test
    fun explicitTimeoutIsSeparateFromZeroByteCloseAndPass() {
        val learner = RootSocketModelLearning(byteArrayOf(1))
        val data = line(
            4, entry(1, 1, "split", 0, true), entry(2, 2, "pass", 0, true),
            entry(3, 2, "split", 20000),
        )
        var count = 0
        repeat(2) {
            learner.consume(epoch, data, { _, _, batch ->
                val bytes = ByteBuffer.wrap(batch)
                assertEquals(33, bytes.remaining())
                assertEquals(1, bytes.get().toInt())
                assertEquals(1, bytes.get().toInt())
                assertEquals(2, bytes.get().toInt())
                assertEquals(0L, bytes.long)
                assertEquals(2, bytes.get().toInt())
                assertEquals(2, bytes.get().toInt())
                assertEquals(2, bytes.get().toInt())
                assertEquals(0L, bytes.long)
                assertEquals(2, bytes.get().toInt())
                assertEquals(1, bytes.get().toInt())
                assertEquals(1, bytes.get().toInt())
                assertEquals(20000L, bytes.long)
                count++
                byteArrayOf(2)
            }) { _, _ -> true }
        }
        assertEquals(1, count)
        for (bad in listOf(
            line(4, entry(4, 1, "split", 0)),
            line(4, entry(4, 1, "split", 20000, true)),
            line(4, entry(4, 1, "split", 0, true)).replace("\"first_reply_timeout\":true", "\"first_reply_timeout\":\"true\""),
        )) {
            assertFailsWith<IllegalArgumentException> {
                learner.consume(epoch, bad, { _, _, _ -> error("unexpected training") }) { _, _ -> false }
            }
        }
    }

    @Test
    fun diagnosticsWithoutModelAreGroupedAndDeduplicated() {
        val learner = RootSocketModelLearning(null)
        val data = line(
            4, entry(1, 1, "split", 15000), entry(2, 1, "split", 0, true),
            entry(3, 2, "pass", 17000),
        ) + line(6, entry(1, 1, "split", 18000))
        val expected = mapOf(
            RootSocketObservationKey(4, "TLS", "split") to RootSocketObservationCounts(1, 1),
            RootSocketObservationKey(4, "HTTP", "pass") to RootSocketObservationCounts(1, 0),
            RootSocketObservationKey(6, "TLS", "split") to RootSocketObservationCounts(1, 0),
        )
        var reports = 0
        repeat(3) {
            learner.consume(epoch, data, { _, _, _ -> error("no model") }, report = {
                assertEquals(expected, it)
                ++reports == 2
            }) { _, _ -> error("no model") }
        }
        assertEquals(2, reports)
        learner.consume(epoch, data, { _, _, _ -> error("no model") }, report = { error("duplicate") }) { _, _ ->
            error("no model")
        }
    }

    @Test
    fun diagnosticCursorIsIndependentOfFailedModelCommit() {
        val learner = RootSocketModelLearning(byteArrayOf(1))
        val data = line(4, entry(1, 2, "pass", 20000))
        var reports = 0
        var trainings = 0
        var commits = 0
        repeat(3) {
            learner.consume(epoch, data, { _, _, _ ->
                trainings++
                byteArrayOf(2)
            }, report = {
                assertEquals(mapOf(RootSocketObservationKey(4, "HTTP", "pass") to RootSocketObservationCounts(1, 0)), it)
                reports++
                true
            }) { _, _ -> ++commits == 2 }
        }
        assertEquals(1, reports)
        assertEquals(2, trainings)
        assertEquals(2, commits)
    }

    @Test
    fun diagnosticsRejectMalformedOrStaleSnapshotBeforePublication() {
        val learner = RootSocketModelLearning(null)
        val one = line(4, entry(1, 1, "split", 20000))
        fun read(data: String, current: RootSocketTrainingEpoch = epoch) {
            learner.consume(
                current, data, { _, _, _ -> error("no model") },
                report = { error("invalid report") },
            ) { _, _ -> error("no model") }
        }
        read(one, epoch.copy(generation = 8))
        assertFailsWith<IllegalArgumentException> { read(one + line(6, entry(1, 1, "pass", 0))) }
        // The rejected batch did not advance the diagnostic cursor.
        var accepted = 0
        learner.consume(epoch, one, { _, _, _ -> error("no model") }, report = {
            accepted++
            true
        }) { _, _ -> error("no model") }
        assertEquals(1, accepted)
    }

    @Test
    fun oversizedBatchDoesNotPublishOrConsumeEvidence() {
        val learner = RootSocketModelLearning(byteArrayOf(1))
        val data = line(4, entry(1, 1, "split", 20000))
        assertFailsWith<IllegalArgumentException> {
            learner.consume(
                epoch, " ".repeat(2 * RootSocketModelLearning.MAX_SNAPSHOT_BYTES + 5),
                { _, _, _ -> error("unexpected training") },
                report = { error("unexpected publication") },
            ) { _, _ -> error("unexpected commit") }
        }
        var reports = 0
        learner.consume(
            epoch, data, { _, _, _ -> byteArrayOf(2) },
            report = { reports++; true },
        ) { _, _ -> true }
        assertEquals(1, reports)
    }

    @Test
    fun malformedSecondFamilyCannotPublishFirstFamilyOrTrain() {
        val learner = RootSocketModelLearning(byteArrayOf(1))
        val first = line(4, entry(1, 1, "split", 20000))
        val second = line(6, entry(1, 1, "pass", -1))
        assertFailsWith<IllegalArgumentException> {
            learner.consume(
                epoch, first + second, { _, _, _ -> error("unexpected training") },
                report = { error("unexpected publication") },
            ) { _, _ -> error("unexpected commit") }
        }
        var trained = 0
        var reported = 0
        learner.consume(
            epoch, first, { _, _, _ -> trained++; byteArrayOf(2) },
            report = { reported++; true },
        ) { _, _ -> true }
        assertEquals(1, trained)
        assertEquals(1, reported)
    }

    @Test
    fun exactRootSnapshotCommitLeavesVpnAndRegeneratedModelAlone() {
        val directory = Files.createTempDirectory("dppass-root-learning-test").toFile()
        try {
            val vpn = Zapret2NeuralModel.build(Kind.STRATEGY, 32)
            val root = Zapret2NeuralModel.build(Kind.ROOT_SOCKET, 32)
            val replacement = Zapret2NeuralModel.build(Kind.ROOT_SOCKET, 32)
            val snapshot = JSONObject(root.decodeToString()).apply {
                put("observations", 1)
                getJSONArray("context_observations").put(3, 1)
            }.toString().encodeToByteArray()
            assertTrue(Zapret2NeuralModel.store(directory, Kind.STRATEGY, vpn))
            assertTrue(Zapret2NeuralModel.store(directory, Kind.ROOT_SOCKET, root))
            val learner = RootSocketModelLearning(root)
            val data = line(4, entry(1, 1, "split", 20000))
            learner.consume(epoch, data, { _, _, _ -> snapshot }) { expected, next ->
                assertTrue(Zapret2NeuralModel.store(directory, Kind.ROOT_SOCKET, replacement))
                Zapret2NeuralModel.storeLearnedSnapshot(directory, Kind.ROOT_SOCKET, next, expected).also { assertFalse(it) }
            }
            assertContentEquals(replacement, Zapret2NeuralModel.readVerified(directory, Kind.ROOT_SOCKET))
            assertTrue(Zapret2NeuralModel.store(directory, Kind.ROOT_SOCKET, root))
            learner.consume(epoch, data, { _, _, _ -> snapshot }) { expected, next ->
                Zapret2NeuralModel.storeLearnedSnapshot(directory, Kind.ROOT_SOCKET, next, expected).also { assertTrue(it) }
            }
            assertContentEquals(vpn, Zapret2NeuralModel.readVerified(directory, Kind.STRATEGY))
            assertContentEquals(snapshot, Zapret2NeuralModel.readVerified(directory, Kind.ROOT_SOCKET))
        } finally {
            directory.deleteRecursively()
        }
    }

    private fun line(family: Int, vararg entries: String): String =
        "$family {\"version\":2,\"executor\":2,\"session\":\"${epoch.session}\",\"generation\":${epoch.generation}," +
            "\"network\":\"${epoch.network}\",\"observations\":[${entries.joinToString(",")}]}\n"

    private fun entry(sequence: Long, transport: Int, method: String, bytes: Long, timeout: Boolean = false): String =
        "{\"sequence\":$sequence,\"transport\":$transport,\"method\":\"$method\",\"downstream_bytes\":$bytes,\"first_reply_timeout\":$timeout}"
}

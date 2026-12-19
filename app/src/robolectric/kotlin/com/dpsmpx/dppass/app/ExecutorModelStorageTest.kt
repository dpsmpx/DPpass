package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.Zapret2NeuralModel.Kind
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.nio.file.Files
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36], manifest = Config.NONE)
class ExecutorModelStorageTest {
    @Test
    fun dptsCreatesOnlyMissingStrategyWhileOwned() = withDirectory { directory ->
        val file = File(directory, Kind.STRATEGY.filename)
        var checks = 0
        assertNull(Zapret2NeuralModel.createForDptsIfAbsent(directory) { ++checks == 1 })
        assertFalse(file.exists())
        val generated = requireNotNull(Zapret2NeuralModel.createForDptsIfAbsent(directory) { true })
        assertContentEquals(generated, Zapret2NeuralModel.readVerified(directory, Kind.STRATEGY))
        assertNull(Zapret2NeuralModel.createForDptsIfAbsent(directory) { true })
        assertContentEquals(generated, file.readBytes())
    }

    @Test
    fun dptsPreservesCorruptAndInterveningFiles() = withDirectory { directory ->
        val file = File(directory, Kind.STRATEGY.filename)
        val damaged = byteArrayOf(1, 2)
        assertNull(
            Zapret2NeuralModel.createForDptsIfAbsent(directory) {
                file.writeBytes(damaged)
                true
            },
        )
        assertNull(Zapret2NeuralModel.createForDptsIfAbsent(directory) { true })
        assertContentEquals(damaged, file.readBytes())
    }

    @Test
    fun exactModelKindIsRequiredOnDisk() = withDirectory { directory ->
        val models = Kind.entries.associateWith { Zapret2NeuralModel.build(it, 32) }
        assertEquals(models.size, models.keys.map { it.filename }.distinct().size)
        for ((destination, own) in models) {
            assertTrue(Zapret2NeuralModel.store(directory, destination, own))
            for ((source, foreign) in models) {
                if (source == destination) continue
                assertFalse(Zapret2NeuralModel.store(directory, destination, foreign), "$source to $destination")
                assertContentEquals(own, Zapret2NeuralModel.readVerified(directory, destination))
            }
        }
        File(directory, Kind.ROOT_PACKET.filename).writeBytes(models.getValue(Kind.ROOT_SOCKET))
        assertNull(Zapret2NeuralModel.readVerified(directory, Kind.ROOT_PACKET))
        assertContentEquals(models.getValue(Kind.ROOT_SOCKET), Zapret2NeuralModel.readVerified(directory, Kind.ROOT_SOCKET))
    }

    @Test
    fun learnedSnapshotReplacesOnlyItsOwnCurrentFile() = withDirectory { directory ->
        val root = Zapret2NeuralModel.build(Kind.ROOT_SOCKET, 32)
        val vpn = Zapret2NeuralModel.build(Kind.STRATEGY, 32)
        val packet = Zapret2NeuralModel.build(Kind.ROOT_PACKET, 32)
        assertTrue(Zapret2NeuralModel.store(directory, Kind.ROOT_SOCKET, root))
        assertTrue(Zapret2NeuralModel.store(directory, Kind.STRATEGY, vpn))
        assertTrue(Zapret2NeuralModel.store(directory, Kind.ROOT_PACKET, packet))
        val next = JSONObject(root.decodeToString()).apply {
            put("observations", 1)
            getJSONArray("context_observations").put(0, 1)
        }.toString().encodeToByteArray()
        assertFalse(Zapret2NeuralModel.storeLearnedSnapshot(directory, Kind.STRATEGY, next, vpn))
        assertFalse(Zapret2NeuralModel.storeLearnedSnapshot(directory, Kind.ROOT_PACKET, next, packet))
        assertTrue(Zapret2NeuralModel.storeLearnedSnapshot(directory, Kind.ROOT_SOCKET, next, root))
        assertFalse(Zapret2NeuralModel.storeLearnedSnapshot(directory, Kind.ROOT_SOCKET, root, next))
        assertFalse(Zapret2NeuralModel.storeLearnedSnapshot(directory, Kind.ROOT_SOCKET, next, root))
        assertContentEquals(next, Zapret2NeuralModel.readVerified(directory, Kind.ROOT_SOCKET))
        assertContentEquals(vpn, Zapret2NeuralModel.readVerified(directory, Kind.STRATEGY))
        assertContentEquals(packet, Zapret2NeuralModel.readVerified(directory, Kind.ROOT_PACKET))
    }

    @Test
    fun rootValidationRejectsVpnCalibrationAndEnforcesContextQuota() {
        for (kind in listOf(Kind.ROOT_SOCKET, Kind.ROOT_PACKET)) {
            val raw = Zapret2NeuralModel.buildParameters(kind, 100_000)
            assertTrue(Zapret2NeuralModel.verify(raw, kind))
            for (field in listOf("verified_html_bias", "verified_html_observations")) {
                val withCalibration = JSONObject(raw.decodeToString()).put(field, JSONArray())
                assertFalse(Zapret2NeuralModel.verify(withCalibration.toString().encodeToByteArray(), kind))
            }
            val tooMany = JSONObject(raw.decodeToString())
            val sparse = tooMany.getJSONObject("sparse")
            val firstContextQuota = 1 + (Zapret2NeuralModel.MAX_SPARSE_ENTRIES - 1) / kind.contexts
            repeat(firstContextQuota + 1) { index -> sparse.put((index * kind.contexts).toString(), 0.25) }
            assertFalse(Zapret2NeuralModel.verify(tooMany.toString().encodeToByteArray(), kind))
        }
    }

    @Test fun portableContextCandidateKeepsExecutorIsolationAndDoesNotInstall() = withDirectory { directory ->
        for (kind in listOf(Kind.STRATEGY, Kind.ROOT_SOCKET)) {
            val trained = JSONObject(Zapret2NeuralModel.build(kind, 32).decodeToString()).apply {
                put("observations", 4)
                getJSONArray("context_observations").put(0, 4)
                put("context_trained_millis", JSONArray("[1000,0,0,0,0,0,0,0,0]"))
                getJSONArray("context_bias").getJSONArray(0).put(9, 2.0)
                getJSONArray("context_bias").getJSONArray(0).put(13, 3.0)
            }.toString().encodeToByteArray()
            assertTrue(Zapret2NeuralModel.store(directory, kind, trained))
            val prior = requireNotNull(Zapret2NeuralModel.portableContextPrior(directory, kind, 1000))
            val candidate = requireNotNull(Zapret2NeuralModel.portableContextCandidate(kind, prior, 1000))
            assertTrue(Zapret2NeuralModel.verify(candidate, kind))
            val json = JSONObject(candidate.decodeToString())
            assertEquals(0, json.getInt("observations"))
            assertFalse(json.has("context_trained_millis"))
            assertEquals(0.0, json.getJSONArray("context_bias").getJSONArray(0).getDouble(9))
            assertEquals(0.5, json.getJSONArray("portable_context_bias").getJSONArray(0).getDouble(9))
            assertEquals(0.0, json.getJSONArray("portable_context_bias").getJSONArray(0).getDouble(13))
            assertEquals(1000L, json.getJSONArray("portable_context_trained_millis").getLong(0))
            val other = if (kind == Kind.STRATEGY) Kind.ROOT_SOCKET else Kind.STRATEGY
            assertNull(Zapret2NeuralModel.portableContextCandidate(other, prior, 1000))
            assertNull(Zapret2NeuralModel.portableContextCandidate(Kind.ROOT_PACKET, prior, 1000))
            assertContentEquals(trained, Zapret2NeuralModel.readVerified(directory, kind))
        }
    }

    @Test fun portableContextArchiveInstallsOnlySelectedAbsentExecutor() = withDirectory { directory ->
        val password = "synthetic archive password".toCharArray()
        try {
            val sourceDir = File(directory, "source")
            val priors = listOf(
                Kind.STRATEGY to com.dpsmpx.dppass.connection.PortableContextPrior.Executor.VPN,
                Kind.ROOT_SOCKET to com.dpsmpx.dppass.connection.PortableContextPrior.Executor.ROOT_SOCKET,
            ).associate { (kind, executor) ->
                val trained = JSONObject(Zapret2NeuralModel.build(kind, 32).decodeToString()).apply {
                    put("observations", 4)
                    getJSONArray("context_observations").put(0, 4)
                    put("context_trained_millis", JSONArray("[1000,0,0,0,0,0,0,0,0]"))
                    getJSONArray("context_bias").getJSONArray(0).put(9, 2.0)
                }.toString().encodeToByteArray()
                assertTrue(Zapret2NeuralModel.store(sourceDir, kind, trained))
                executor to requireNotNull(Zapret2NeuralModel.portableContextPrior(sourceDir, kind, 1000))
            }
            val source = com.dpsmpx.dppass.subscriptions.Subscription(
                com.dpsmpx.dppass.core.SubscriptionId("s-test"), "Test",
                com.dpsmpx.dppass.subscriptions.SubscriptionSource.Url(com.dpsmpx.dppass.diagnostics.Secret("https://example.test/token")),
            )
            val archive = requireNotNull(
                com.dpsmpx.dppass.connection.PortableSubscriptionArchive.export(
                    com.dpsmpx.dppass.subscriptions.SubscriptionsState(listOf(source), null),
                    com.dpsmpx.dppass.connection.ActivationState.EMPTY, null, false, password,
                    nowMillis = 1000, contextPriors = priors,
                ).valueOrNull(),
            )
            val preview = requireNotNull(com.dpsmpx.dppass.connection.PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            assertFalse(Zapret2NeuralModel.installPortableContextPrior(directory, Kind.STRATEGY, preview, 999))
            assertFalse(Zapret2NeuralModel.installPortableContextPrior(directory, Kind.ROOT_PACKET, preview, 1000))
            val corrupt = File(directory, Kind.STRATEGY.filename)
            corrupt.writeBytes(byteArrayOf(1))
            assertFalse(Zapret2NeuralModel.installPortableContextPrior(directory, Kind.STRATEGY, preview, 1000))
            assertContentEquals(byteArrayOf(1), corrupt.readBytes())
            assertTrue(corrupt.delete())
            assertTrue(Zapret2NeuralModel.installPortableContextPrior(directory, Kind.STRATEGY, preview, 1000))
            assertNull(Zapret2NeuralModel.readVerified(directory, Kind.ROOT_SOCKET))
            val installed = requireNotNull(Zapret2NeuralModel.readVerified(directory, Kind.STRATEGY))
            assertEquals(0, JSONObject(installed.decodeToString()).getInt("observations"))
            assertNull(Zapret2NeuralModel.portableContextPrior(directory, Kind.STRATEGY, 1000))
            assertFalse(Zapret2NeuralModel.installPortableContextPrior(directory, Kind.STRATEGY, preview, 1000))
            assertTrue(Zapret2NeuralModel.installPortableContextPrior(directory, Kind.ROOT_SOCKET, preview, 1000))
            assertContentEquals(installed, Zapret2NeuralModel.readVerified(directory, Kind.STRATEGY))
        } finally {
            password.fill('\u0000')
        }
    }

    @Test fun portableResidualCannotBeRewrittenByLearningSnapshot() = withDirectory { directory ->
        val kind = Kind.STRATEGY
        val baseline = JSONObject(Zapret2NeuralModel.build(kind, 32).decodeToString())
        val weights = JSONArray().apply {
            repeat(9) { i -> put(JSONArray().apply { repeat(81) { j -> put(if (i == 0 && j == 9) 0.5 else 0.0) } }) }
        }
        baseline.put("portable_context_bias", weights)
        baseline.put("portable_context_trained_millis", JSONArray("[1000,0,0,0,0,0,0,0,0]"))
        val raw = baseline.toString().encodeToByteArray()
        assertTrue(Zapret2NeuralModel.store(directory, kind, raw))
        val learned = JSONObject(raw.decodeToString()).apply {
            put("observations", 4)
            getJSONArray("context_observations").put(0, 4)
        }.toString().encodeToByteArray()
        assertTrue(Zapret2NeuralModel.storeLearnedSnapshot(directory, kind, learned, raw))
        for (invalid in listOf(
            JSONObject(learned.decodeToString()).apply { remove("portable_context_bias"); remove("portable_context_trained_millis") },
            JSONObject(learned.decodeToString()).apply { getJSONArray("portable_context_trained_millis").put(0, 2000) },
            JSONObject(learned.decodeToString()).apply { getJSONArray("portable_context_bias").getJSONArray(0).put(9, 0.25) },
        )) {
            assertFalse(Zapret2NeuralModel.storeLearnedSnapshot(directory, kind, invalid.toString().encodeToByteArray(), learned))
        }
        for (invalid in listOf(
            JSONObject(raw.decodeToString()).apply { remove("portable_context_trained_millis") },
            JSONObject(raw.decodeToString()).apply { getJSONArray("portable_context_bias").getJSONArray(0).put(13, 0.5) },
            JSONObject(raw.decodeToString()).apply { getJSONArray("portable_context_bias").getJSONArray(0).put(9, 1.5) },
            JSONObject(raw.decodeToString()).apply { getJSONArray("portable_context_trained_millis").put(0, 0) },
        )) {
            assertFalse(Zapret2NeuralModel.verify(invalid.toString().encodeToByteArray(), kind))
        }
        assertContentEquals(learned, Zapret2NeuralModel.readVerified(directory, kind))
    }

    @Test fun strategyContextProvenanceIsOptionalStrictAndExecutorScoped() = withDirectory { directory ->
        for (kind in listOf(Kind.STRATEGY, Kind.ROOT_SOCKET)) {
            val initial = Zapret2NeuralModel.build(kind, 32)
            assertTrue(Zapret2NeuralModel.store(directory, kind, initial))
            val local = JSONObject(initial.decodeToString()).apply {
                put("observations", 1)
                getJSONArray("context_observations").put(0, 1)
                put("context_trained_millis", JSONArray("[1000,0,0,0,0,0,0,0,0]"))
            }
            val raw = local.toString().encodeToByteArray()
            assertTrue(Zapret2NeuralModel.storeLearnedSnapshot(directory, kind, raw, initial))
            val legacy = JSONObject(raw.decodeToString()).apply { remove("context_trained_millis") }.toString().encodeToByteArray()
            assertFalse(Zapret2NeuralModel.storeLearnedSnapshot(directory, kind, legacy, raw))
            for (bad in listOf(
                "[]", "[1000,1,0,0,0,0,0,0,0]", "[-1,0,0,0,0,0,0,0,0]",
                "[1.5,0,0,0,0,0,0,0,0]", "[null,0,0,0,0,0,0,0,0]", "[\"1000\",0,0,0,0,0,0,0,0]",
            )) {
                val changed = JSONObject(raw.decodeToString()).put("context_trained_millis", JSONArray(bad))
                assertFalse(Zapret2NeuralModel.verify(changed.toString().encodeToByteArray(), kind))
            }
            assertContentEquals(raw, Zapret2NeuralModel.readVerified(directory, kind))
        }
        for (kind in listOf(Kind.SERVER, Kind.ROOT_PACKET)) {
            val raw = JSONObject(Zapret2NeuralModel.build(kind, 32).decodeToString())
                .put("context_trained_millis", JSONArray("[0,0,0,0,0,0,0,0,0]")).toString().encodeToByteArray()
            assertFalse(Zapret2NeuralModel.verify(raw, kind))
        }
    }

    @Test fun persistedServerTrainingProvenanceEnablesVerifiedExportOnly() = withDirectory { directory ->
        val kind = Kind.SERVER
        val initial = Zapret2NeuralModel.build(kind, 32)
        assertTrue(Zapret2NeuralModel.store(directory, kind, initial))
        assertNull(Zapret2NeuralModel.portableServerPrior(directory, 1000))
        val trained = JSONObject(initial.decodeToString()).apply {
            put("observations", 4)
            put("trained_millis", 1000L)
            getJSONArray("context_observations").put(0, 4)
        }
        val raw = trained.toString().encodeToByteArray()
        assertTrue(Zapret2NeuralModel.store(directory, kind, raw))
        val prior = requireNotNull(Zapret2NeuralModel.portableServerPrior(directory, 1000))
        assertFalse("seed" in prior.fields)
        assertFalse("sparse" in prior.fields)
        assertNull(Zapret2NeuralModel.portableServerPrior(directory, 999))
        assertNull(
            Zapret2NeuralModel.portableServerPrior(
                directory,
                1001L + com.dpsmpx.dppass.connection.PortableServerPrior.MAX_AGE_MILLIS,
            ),
        )
        for (invalid in listOf<Any>(0, -1, "1000", 1.5, JSONObject.NULL)) {
            val bad = JSONObject(raw.decodeToString()).put("trained_millis", invalid).toString().encodeToByteArray()
            assertFalse(Zapret2NeuralModel.store(directory, kind, bad))
            assertContentEquals(raw, Zapret2NeuralModel.readVerified(directory, kind))
        }
        val noEvidence = JSONObject(raw.decodeToString()).put("observations", 0).toString().encodeToByteArray()
        assertFalse(Zapret2NeuralModel.store(directory, kind, noEvidence))
        for (other in Kind.entries.filter { it != kind }) {
            val foreign = JSONObject(Zapret2NeuralModel.build(other, 32).decodeToString()).apply {
                put("observations", 4)
                put("trained_millis", 1000L)
            }.toString().encodeToByteArray()
            assertFalse(Zapret2NeuralModel.verify(foreign, other))
        }
        assertContentEquals(raw, Zapret2NeuralModel.readVerified(directory, kind))
    }

    @Test fun portableServerCandidatePassesNativeStorageValidationWithoutLocalEvidence() = withDirectory { directory ->
        val kind = Kind.SERVER
        val local = JSONObject(Zapret2NeuralModel.build(kind, 32).decodeToString()).apply {
            put("observations", 4)
            put("trained_millis", 1000)
            getJSONArray("context_observations").put(0, 4)
        }.toString().encodeToByteArray()
        assertTrue(Zapret2NeuralModel.verify(local, kind))
        val prior = requireNotNull(com.dpsmpx.dppass.connection.PortableServerPrior.project(local, 1000))
        val cold = requireNotNull(com.dpsmpx.dppass.connection.PortableServerPrior.coldStart(prior, "fedcba9876543210", 1000))
        assertTrue(Zapret2NeuralModel.verify(cold, kind))
        val token = requireNotNull(Zapret2NeuralModel.editToken(directory, kind))
        assertFalse(token.present)
        assertTrue(Zapret2NeuralModel.replaceForEdit(directory, token, cold))
        assertFalse(Zapret2NeuralModel.replaceForEdit(directory, token, local))
        assertContentEquals(cold, Zapret2NeuralModel.readVerified(directory, kind))
        assertNull(com.dpsmpx.dppass.connection.PortableServerPrior.project(cold, 1000))
    }

    @Test fun portableServerArchiveInstallsOnlyIntoAbsentModel() = withDirectory { directory ->
        val kind = Kind.SERVER
        val password = "synthetic archive password".toCharArray()
        try {
            val local = JSONObject(Zapret2NeuralModel.build(kind, 32).decodeToString()).apply {
                put("observations", 4)
                put("trained_millis", 1000)
                getJSONArray("context_observations").put(0, 4)
            }.toString().encodeToByteArray()
            // Exercise the same verified file projection used by the UI.
            val sourceDirectory = File(directory, "source")
            assertTrue(Zapret2NeuralModel.store(sourceDirectory, kind, local))
            val prior = requireNotNull(Zapret2NeuralModel.portableServerPrior(sourceDirectory, 1000))
            val source = com.dpsmpx.dppass.subscriptions.Subscription(
                com.dpsmpx.dppass.core.SubscriptionId("s-test"), "Test",
                com.dpsmpx.dppass.subscriptions.SubscriptionSource.Url(com.dpsmpx.dppass.diagnostics.Secret("https://example.test/token")),
            )
            val archive = requireNotNull(
                com.dpsmpx.dppass.connection.PortableSubscriptionArchive.export(
                    com.dpsmpx.dppass.subscriptions.SubscriptionsState(listOf(source), null),
                    com.dpsmpx.dppass.connection.ActivationState.EMPTY, null, false, password,
                    serverPrior = prior, nowMillis = 1000,
                ).valueOrNull(),
            )
            val preview = requireNotNull(com.dpsmpx.dppass.connection.PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            assertFalse(Zapret2NeuralModel.installPortableServerPrior(directory, preview, 999))
            assertFalse(
                Zapret2NeuralModel.installPortableServerPrior(
                    directory, preview,
                    1001 + com.dpsmpx.dppass.connection.PortableServerPrior.MAX_AGE_MILLIS,
                ),
            )
            val path = File(directory, kind.filename)
            path.writeBytes(byteArrayOf(1))
            assertFalse(Zapret2NeuralModel.installPortableServerPrior(directory, preview, 1000))
            assertContentEquals(byteArrayOf(1), path.readBytes())
            assertTrue(path.delete())
            assertTrue(Zapret2NeuralModel.installPortableServerPrior(directory, preview, 1000))
            val installed = requireNotNull(Zapret2NeuralModel.readVerified(directory, kind))
            val decoded = JSONObject(installed.decodeToString())
            assertEquals(0, decoded.getInt("observations"))
            assertFalse(decoded.has("trained_millis"))
            assertEquals(0, decoded.getJSONObject("sparse").length())
            assertFalse(Zapret2NeuralModel.installPortableServerPrior(directory, preview, 1000))
            assertContentEquals(installed, Zapret2NeuralModel.readVerified(directory, kind))
        } finally {
            password.fill('\u0000')
        }
    }

    @Test fun staleEditCannotReplaceOrDeleteNewGeneration() = withDirectory { directory ->
        val kind = Kind.ROOT_SOCKET
        val first = Zapret2NeuralModel.build(kind, 32)
        val second = Zapret2NeuralModel.build(kind, 128)
        assertTrue(Zapret2NeuralModel.store(directory, kind, first))
        val token = requireNotNull(Zapret2NeuralModel.editToken(directory, kind))
        assertTrue(token.present)
        assertTrue(Zapret2NeuralModel.replaceForEdit(directory, token, second))
        assertFalse(Zapret2NeuralModel.replaceForEdit(directory, token, first))
        assertFalse(Zapret2NeuralModel.deleteForEdit(directory, token))
        assertContentEquals(second, Zapret2NeuralModel.readVerified(directory, kind))
    }

    @Test fun confirmedEditCanReplaceLearnedWeightsOfSameGenerationOnly() = withDirectory { directory ->
        val kind = Kind.STRATEGY
        val first = Zapret2NeuralModel.build(kind, 32)
        assertTrue(Zapret2NeuralModel.store(directory, kind, first))
        val token = requireNotNull(Zapret2NeuralModel.editToken(directory, kind))
        val learned = JSONObject(first.decodeToString()).apply {
            put("observations", 1)
            getJSONArray("context_observations").put(0, 1)
        }.toString().encodeToByteArray()
        assertTrue(Zapret2NeuralModel.storeLearnedSnapshot(directory, kind, learned, first))
        assertEquals(token, Zapret2NeuralModel.editToken(directory, kind))
        val replacement = Zapret2NeuralModel.build(kind, 32)
        assertTrue(Zapret2NeuralModel.replaceForEdit(directory, token, replacement))
        assertFalse(Zapret2NeuralModel.storeLearnedSnapshot(directory, kind, learned, first))
    }

    @Test fun absentTokenCannotOverwriteAnInterveningGenerationOrOtherModelKind() = withDirectory { directory ->
        val kind = Kind.SERVER
        val token = requireNotNull(Zapret2NeuralModel.editToken(directory, kind))
        assertFalse(token.present)
        assertFalse(Zapret2NeuralModel.replaceForEdit(directory, token, Zapret2NeuralModel.build(Kind.STRATEGY, 32)))
        val first = Zapret2NeuralModel.build(kind, 32)
        assertTrue(Zapret2NeuralModel.replaceForEdit(directory, token, first))
        assertFalse(Zapret2NeuralModel.replaceForEdit(directory, token, Zapret2NeuralModel.build(kind, 32)))
        assertFalse(Zapret2NeuralModel.deleteForEdit(directory, token))
        assertTrue(Zapret2NeuralModel.deleteForEdit(directory, requireNotNull(Zapret2NeuralModel.editToken(directory, kind))))
        assertNull(Zapret2NeuralModel.readVerified(directory, kind))
    }

    @Test fun corruptBoundedFileRequiresMatchingIdentityAndLinksAreRefused() = withDirectory { directory ->
        val kind = Kind.SERVER
        val path = File(directory, kind.filename)
        path.writeBytes(byteArrayOf(1))
        val token = requireNotNull(Zapret2NeuralModel.editToken(directory, kind))
        assertTrue(token.present)
        assertNull(token.hidden)
        path.writeBytes(byteArrayOf(2))
        assertFalse(Zapret2NeuralModel.deleteForEdit(directory, token))
        assertFalse(Zapret2NeuralModel.replaceForEdit(directory, token, Zapret2NeuralModel.build(kind, 32)))
        val current = requireNotNull(Zapret2NeuralModel.editToken(directory, kind))
        assertTrue(Zapret2NeuralModel.deleteForEdit(directory, current))
        val foreign = File(directory, "other").apply { writeText("keep") }
        Files.createSymbolicLink(path.toPath(), foreign.toPath())
        assertNull(Zapret2NeuralModel.editToken(directory, kind))
        assertEquals("keep", foreign.readText())
    }

    private fun withDirectory(block: (File) -> Unit) {
        val directory = Files.createTempDirectory("executor-models").toFile()
        try {
            block(directory)
        } finally {
            directory.deleteRecursively()
        }
    }
}

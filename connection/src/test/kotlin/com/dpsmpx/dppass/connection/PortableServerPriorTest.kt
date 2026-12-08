package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortableServerPriorTest {
    private val trained = 1_000L
    private fun vector(size: Int, value: Double) = JsonArray(List(size) { JsonNumber(value.toString()) })
    private fun matrix(rows: Int, cols: Int, value: Double) = JsonArray(List(rows) { vector(cols, value) })
    private fun fixture(deep: Int = 0) = Json.obj(
        "format" to JsonString(PortableServerPrior.FORMAT), "trained_millis" to Json.num(trained),
        "parameters" to Json.num(10_000), "seed" to JsonString("0123456789abcdef"),
        "hidden" to matrix(8, 8, 0.5), "bias" to vector(8, 0.1),
        "deep_hidden" to matrix(deep, 8, 0.25), "deep_bias" to vector(deep, 0.0),
        "output" to matrix(6, if (deep == 0) 8 else deep, 2.0), "output_bias" to vector(6, -2.0),
        "context_bias" to JsonArray(emptyList()),
        "context_observations" to JsonArray(List(6) { Json.num(if (it == 0) 4 else 0) }),
        "sparse" to Json.obj("0" to JsonNumber("0.75")), "sparse_recency" to JsonArray(listOf(Json.num(0))),
        "observations" to Json.num(4),
    )

    private fun project(local: JsonObject, now: Long = trained) =
        PortableServerPrior.project(Json.write(local, pretty = false).encodeToByteArray(), now)

    @Test
    fun projectionAndColdStartKeepOnlyIndependentDenseParameters() {
        for (deep in listOf(0, 4)) {
            val local = fixture(deep)
            val prior = assertNotNull(project(local))
            for (key in listOf("seed", "parameters", "sparse", "sparse_recency", "observations", "context_observations")) {
                assertFalse(key in prior.fields)
            }
            val width = if (deep == 0) 8 else deep
            val heads = (prior["output"] as JsonArray).items
            assertEquals(vector(width, 2.0), heads.first())
            assertEquals(vector(width, 0.0), heads.last())
            val bytes = assertNotNull(PortableServerPrior.coldStart(prior, "fedcba9876543210", trained))
            val model = Json.parse(bytes.decodeToString()) as JsonObject
            assertEquals(local["hidden"], model["hidden"])
            assertEquals(local["deep_hidden"], model["deep_hidden"])
            assertEquals(JsonString("fedcba9876543210"), model["seed"])
            assertEquals(Json.num(72 + deep * 9 + 6 * (width + 1)), model["parameters"])
            assertEquals(Json.num(0), model["observations"])
            assertEquals(JsonArray(List(6) { Json.num(0) }), model["context_observations"])
            assertEquals(JsonObject(emptyMap()), model["sparse"])
            assertFalse("trained_millis" in model.fields)
            assertFalse("sparse_recency" in model.fields)
            assertEquals(vector(width, 0.5), (model["output"] as JsonArray).items.first())
            assertTrue(((model["output_bias"] as JsonArray).items.first() as JsonNumber).text.toDouble() == -0.5)
            assertNull(project(model))
        }
    }

    @Test
    fun legacyFutureExpiredMalformedAndUntrainedModelsAreRefused() {
        val local = fixture()
        assertNull(project(JsonObject(local.fields - "trained_millis")))
        assertNull(project(local, trained - 1))
        assertNotNull(project(local, trained + PortableServerPrior.MAX_AGE_MILLIS))
        assertNull(project(local, trained + PortableServerPrior.MAX_AGE_MILLIS + 1))
        for ((key, value) in listOf(
            "trained_millis" to JsonString("1000"),
            "observations" to Json.num(0),
            "context_observations" to JsonArray(List(6) { Json.num(0) }),
            "hidden" to matrix(8, 7, 0.5),
            "output" to matrix(6, 8, 4.1),
            "output_bias" to vector(6, Double.POSITIVE_INFINITY),
            "format" to JsonString("other"),
        )) {
            assertNull(project(JsonObject(local.fields + (key to value))), key)
        }
    }

    @Test
    fun coldStartRejectsForeignFieldsSchemaSeedAndStalePrior() {
        val prior = assertNotNull(project(fixture()))
        val seed = "fedcba9876543210"
        assertNull(PortableServerPrior.coldStart(JsonObject(prior.fields + ("seed" to JsonString(seed))), seed, trained))
        assertNull(PortableServerPrior.coldStart(JsonObject(prior.fields + ("schema" to Json.num(2))), seed, trained))
        assertNull(PortableServerPrior.coldStart(prior, "not-a-seed", trained))
        assertNull(PortableServerPrior.coldStart(prior, seed, trained - 1))
        assertNull(PortableServerPrior.coldStart(prior, seed, trained + PortableServerPrior.MAX_AGE_MILLIS + 1))
    }
}

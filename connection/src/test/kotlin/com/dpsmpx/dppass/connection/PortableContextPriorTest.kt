package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.PortableContextPrior.Executor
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

class PortableContextPriorTest {
    private val now = 1_000L + PortableContextPrior.MAX_AGE_MILLIS
    private fun vector(n: Int, weight: Double) = JsonArray(List(n) { JsonNumber(weight.toString()) })
    private fun ints(values: List<Long>) = JsonArray(values.map { Json.num(it) })
    private fun model(executor: Executor, trained: Boolean): JsonObject = Json.obj(
        "format" to Json.str(executor.format), "parameters" to Json.num(10_000),
        "seed" to Json.str(if (trained) "0123456789abcdef" else "fedcba9876543210"),
        "hidden" to JsonArray(List(8) { vector(8, 0.1) }), "bias" to vector(8, 0.0),
        "deep_hidden" to Json.arr(emptyList()), "deep_bias" to Json.arr(emptyList()),
        "output" to JsonArray(List(9) { vector(8, 0.1) }), "output_bias" to vector(9, 0.0),
        "context_bias" to JsonArray(List(9) { vector(81, if (trained) 2.0 else 0.0) }),
        "context_observations" to ints(List(9) { if (trained) 4L else 0L }),
        "sparse" to if (trained) Json.obj("0" to JsonNumber("0.5")) else Json.obj(),
        "observations" to Json.num(if (trained) 36 else 0),
    ).let { base ->
        if (!trained) {
            base
        } else {
            JsonObject(
                base.fields + (
                    "context_trained_millis" to ints(
                        listOf(
                            now, 999, now, now + 1, now, 0, 0, 0, 0,
                        ),
                    )
                    ),
            )
        }
    }

    private fun raw(model: JsonObject) = Json.write(model, pretty = false).encodeToByteArray()
    private fun heads(prior: JsonObject) = (prior["heads"] as JsonArray).items.map { it as JsonObject }

    @Test
    fun onlyFreshCompatibleHeadsAndIndependentTermsSurvive() {
        for (executor in Executor.entries) {
            val prior = assertNotNull(PortableContextPrior.project(raw(model(executor, true)), executor, now))
            assertEquals(setOf("schema", "format", "heads"), prior.fields.keys)
            assertEquals(
                if (executor == Executor.VPN) listOf(0, 2, 4) else listOf(0, 4),
                heads(prior).map { (it["context"] as JsonNumber).toIntOrNull() },
            )
            val first = (heads(prior).first()["weights"] as JsonArray).items.map { (it as JsonNumber).text.toDouble() }
            assertEquals(2.0, first[9])
            assertEquals(0.0, first[9 + 4])
            assertEquals(0.0, first[9 + 5])
            assertEquals(0.0, first[9 + 6])
            assertEquals(if (executor == Executor.VPN) 2.0 else 0.0, first[0])
            assertEquals(if (executor == Executor.ROOT_SOCKET) 2.0 else 0.0, first[72])
            assertEquals(heads(prior).size, PortableContextPrior.freshHeadCount(prior, executor, now))
            assertEquals(0, PortableContextPrior.freshHeadCount(prior, executor, now + PortableContextPrior.MAX_AGE_MILLIS + 1))
        }
    }

    @Test
    fun candidateKeepsLocalBaselineAndZeroEvidence() {
        val executor = Executor.VPN
        val prior = assertNotNull(PortableContextPrior.project(raw(model(executor, true)), executor, now))
        val baseline = model(executor, false)
        val result = Json.parse(assertNotNull(PortableContextPrior.candidate(prior, executor, raw(baseline), now)).decodeToString()) as JsonObject
        assertEquals(baseline.fields, result.fields - setOf("portable_context_bias", "portable_context_trained_millis"))
        val rows = (result["portable_context_bias"] as JsonArray).items
        assertEquals(ints(listOf(now, 0, now, 0, now, 0, 0, 0, 0)), result["portable_context_trained_millis"])
        assertEquals(JsonNumber("0.5"), (rows[0] as JsonArray).items[9])
        assertEquals(vector(81, 0.0), rows[1])
        assertFalse("context_trained_millis" in result.fields)
        assertNull(PortableContextPrior.project(raw(result), executor, now))
        // Local evidence alone is transferable, never the imported residual.
        val learned = JsonObject(
            result.fields + mapOf(
                "context_observations" to ints(List(9) { 4L }),
                "context_trained_millis" to ints(List(9) { now }), "observations" to Json.num(36),
            ),
        )
        assertNull(PortableContextPrior.project(raw(learned), executor, now))
        assertNull(PortableContextPrior.candidate(prior, executor, raw(model(executor, true)), now))
        assertNull(PortableContextPrior.candidate(prior, Executor.ROOT_SOCKET, raw(model(Executor.ROOT_SOCKET, false)), now))
        assertNull(PortableContextPrior.candidate(prior, executor, raw(baseline), now + PortableContextPrior.MAX_AGE_MILLIS + 1))
    }

    @Test
    fun strictContractRejectsWrongSchemaExtraFieldsAndForbiddenCoefficients() {
        val executor = Executor.VPN
        val local = model(executor, true)
        val prior = assertNotNull(PortableContextPrior.project(raw(local), executor, now))
        val baseline = raw(model(executor, false))
        val first = heads(prior).first()
        val others = heads(prior).drop(1)
        val weights = (first["weights"] as JsonArray).items.toMutableList()
        weights[4] = JsonNumber("0.5")
        val badHead = JsonObject(first.fields + ("weights" to JsonArray(weights)))
        for (bad in listOf(
            JsonObject(prior.fields + ("schema" to Json.num(2))),
            JsonObject(prior.fields + ("seed" to JsonString("private"))),
            JsonObject(prior.fields + ("heads" to JsonArray(listOf(badHead) + others))),
            JsonObject(prior.fields + ("heads" to JsonArray(listOf(first, first)))),
        )) {
            assertNull(PortableContextPrior.candidate(bad, executor, baseline, now))
        }
        assertNull(PortableContextPrior.project(raw(JsonObject(local.fields - "context_trained_millis")), executor, now))
    }
}

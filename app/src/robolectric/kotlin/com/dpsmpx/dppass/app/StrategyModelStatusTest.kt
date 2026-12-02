package com.dpsmpx.dppass.app

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36], manifest = Config.NONE)
class StrategyModelStatusTest {
    @Test fun snapshotCountsContextSlotsAndCalibrationSeparately() {
        val kind = Zapret2NeuralModel.Kind.STRATEGY
        val model = JSONObject(Zapret2NeuralModel.buildParameters(kind, 10_000).decodeToString())
        model.put("sparse", JSONObject().put("0", 0.2).put("9", -0.2).put("1", 0.1))
        model.put("context_observations", JSONArray("[4,2,0,0,0,0,0,0,0]"))
        model.put("observations", 6)
        model.put(
            "verified_html_bias",
            JSONArray().apply {
                repeat(3) { put(JSONArray().apply { repeat(6) { put(0.0) } }) }
            },
        )
        model.put("verified_html_observations", JSONArray("[1,0,0]"))
        val raw = model.toString().encodeToByteArray()
        val status = assertNotNull(Zapret2NeuralModel.strategyStatus(raw))
        assertEquals(10_000L, status.parameters)
        assertEquals(raw.size, status.bytes)
        assertEquals(6L, status.observations)
        assertEquals(4L, status.contexts[0].observations)
        assertEquals(2, status.contexts[0].sparse)
        assertEquals(1, status.contexts[1].sparse)
        assertEquals(minOf(10_000L - status.dense, 4096L), status.contexts.sumOf { it.quota })
        assertEquals(listOf(1L, 0L, 0L), status.html)
        assertNull(Zapret2NeuralModel.strategyStatus(byteArrayOf(1)))
    }

    @Test fun rootSnapshotHasSeparateTcpContextsAndNoHtmlCalibration() {
        val kind = Zapret2NeuralModel.Kind.ROOT_SOCKET
        val model = JSONObject(Zapret2NeuralModel.buildParameters(kind, 10_000).decodeToString())
        model.put("context_observations", JSONArray("[2,3,0,4,5,0,1,0,0]"))
        model.put("observations", 15)
        model.put("sparse", JSONObject().put("0", 0.1).put("4", -0.2))
        val raw = model.toString().encodeToByteArray()
        val state = assertNotNull(Zapret2NeuralModel.strategyStatus(raw, kind))
        assertEquals(9, state.contexts.size)
        assertEquals(listOf(2L, 3L, 0L, 4L, 5L, 0L, 1L, 0L, 0L), state.contexts.map { it.observations })
        assertEquals(1, state.contexts[4].sparse)
        assertEquals(15L, state.observations)
        assertEquals(emptyList<Long>(), state.html)
        assertNull(Zapret2NeuralModel.strategyStatus(raw))
        assertNull(Zapret2NeuralModel.strategyStatus(raw, Zapret2NeuralModel.Kind.SERVER))
    }

    @Test fun serverSnapshotUsesSixIndependentHeadsAndItsOwnDenseBudget() {
        val kind = Zapret2NeuralModel.Kind.SERVER
        val model = JSONObject(Zapret2NeuralModel.buildParameters(kind, 10_000).decodeToString())
        model.put("context_observations", JSONArray("[1,2,3,4,5,6]"))
        model.put("observations", 21)
        model.put("sparse", JSONObject().put("0", 0.1).put("6", -0.2).put("5", 0.3))
        val raw = model.toString().encodeToByteArray()
        val state = assertNotNull(Zapret2NeuralModel.strategyStatus(raw, kind))
        assertEquals(6, state.contexts.size)
        assertEquals(listOf(1L, 2L, 3L, 4L, 5L, 6L), state.contexts.map { it.observations })
        assertEquals(listOf(2, 0, 0, 0, 0, 1), state.contexts.map { it.sparse })
        assertEquals(Zapret2NeuralModel.denseCount(kind, state.hidden, state.deep), state.dense)
        assertEquals(minOf(10_000L - state.dense, 4096L), state.contexts.sumOf { it.quota })
        assertEquals(emptyList<Long>(), state.html)
        assertNull(Zapret2NeuralModel.strategyStatus(raw, Zapret2NeuralModel.Kind.ROOT_SOCKET))
    }

    @Test fun freshModelHasZeroObservationsAndNoSparseAllocation() {
        for (kind in listOf(Zapret2NeuralModel.Kind.SERVER, Zapret2NeuralModel.Kind.ROOT_SOCKET)) {
            val state = assertNotNull(Zapret2NeuralModel.strategyStatus(Zapret2NeuralModel.build(kind, 32), kind))
            assertEquals(0L, state.observations)
            assertEquals(0L, state.contexts.sumOf { it.observations })
            assertEquals(0, state.contexts.sumOf { it.sparse })
            assertEquals(0L, state.contexts.sumOf { it.quota })
        }
    }
}

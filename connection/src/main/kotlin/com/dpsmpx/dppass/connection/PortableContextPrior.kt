package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.engine.Zapret2ProbeCatalog

/**
 * Portable residual affine heads only. Schema 1 binds exact executor/model
 * format, ordered network/transport contexts and feature/slot layout.
 * The random dense baseline, destination-derived terms, sparse entries,
 * calibration, seed and observation counters are never copied.
 */
object PortableContextPrior {
    const val SCHEMA = 1
    const val MAX_AGE_MILLIS = PortableServerPrior.MAX_AGE_MILLIS
    private const val MAX_BYTES = 64 * 1024
    private const val CONTEXTS = 9
    private const val OUTPUTS = 9
    private const val TERMS = 9
    private const val WIDTH = OUTPUTS * TERMS

    enum class Executor(val format: String) {
        VPN(Zapret2ProbeCatalog.modelFormat),
        ROOT_SOCKET(Zapret2ProbeCatalog.rootSocketModelFormat),
    }

    private data class Head(val index: Int, val trained: Long, val weights: List<Double>)
    private fun array(value: JsonValue?): List<JsonValue> = (value as JsonArray).items
    private fun integer(value: JsonValue?): Long = requireNotNull((value as? JsonNumber)?.toLongOrNull())
    private fun number(value: JsonValue): Double =
        (value as JsonNumber).text.toDouble().also { require(it.isFinite() && it in -4.0..4.0) }

    private fun fresh(stamp: Long, now: Long) =
        stamp > 0 && now >= stamp && now - stamp <= MAX_AGE_MILLIS

    // Slot ordering is part of the schema, not inferred from vector length.
    // Context order MOBILE/WIFI/OTHER, each TLS/HTTP/QUIC.
    fun allowedCoefficient(executor: Executor, context: Int, offset: Int): Boolean {
        if (context !in 0 until CONTEXTS || offset !in 0 until WIDTH) return false
        val slot = offset / TERMS
        val term = offset % TERMS
        // Exclude IPv6, hostname-shape and service-specific feature terms.
        if (term in 4..6) return false
        return when (executor) {
            Executor.VPN -> when (context % 3) {
                0 -> slot in 0..5
                1 -> slot in 1..4
                else -> slot in 6..8
            }
            Executor.ROOT_SOCKET -> context % 3 != 2 && slot in setOf(1, 8)
        }
    }

    private fun layout() {
        require(Zapret2ProbeCatalog.modelTcpMethods == listOf("split-1", "split", "fake-3", "fake-5", "disorder", "tlsrec-split"))
        require(Zapret2ProbeCatalog.modelQuicMethods == listOf("fake-3", "fake-5", "pass"))
        require(Zapret2ProbeCatalog.modelOutputs == OUTPUTS)
    }

    private fun vector(weights: List<Double>) = JsonArray(weights.map { JsonNumber(it.toString()) })

    private fun parse(prior: JsonObject, executor: Executor): List<Head> {
        layout()
        require(prior.fields.keys == setOf("schema", "format", "heads"))
        require(prior["schema"] == Json.num(SCHEMA) && prior["format"] == JsonString(executor.format))
        val entries = array(prior["heads"])
        require(entries.size in 1..CONTEXTS)
        var previous = -1
        val heads = entries.map {
            val row = it as JsonObject
            require(row.fields.keys == setOf("context", "trained_millis", "weights"))
            val index = integer(row["context"])
            require(index in 0L until CONTEXTS.toLong() && index > previous.toLong())
            previous = index.toInt()
            val trained = integer(row["trained_millis"])
            require(trained > 0)
            val weights = array(row["weights"]).map(::number)
            require(weights.size == WIDTH && weights.any { it != 0.0 })
            require(weights.indices.all { allowedCoefficient(executor, previous, it) || weights[it] == 0.0 })
            Head(previous, trained, weights)
        }
        require(Json.write(prior, pretty = false).encodeToByteArray().size <= MAX_BYTES)
        return heads
    }

    /** Caller first verifies the actual local snapshot with the executor validator. */
    fun project(raw: ByteArray, executor: Executor, nowMillis: Long): JsonObject? = runCatching {
        layout()
        require(raw.size in 1..PortableServerPrior.MAX_BYTES)
        val local = Json.parse(raw.decodeToString(throwOnInvalidSequence = true), maxDepth = 8) as JsonObject
        require(local["format"] == JsonString(executor.format))
        val counts = array(local["context_observations"]).map(::integer)
        val stamps = array(local["context_trained_millis"]).map(::integer)
        val rows = array(local["context_bias"])
        require(counts.size == CONTEXTS && stamps.size == CONTEXTS && rows.size == CONTEXTS)
        require(counts.all { it in 0L..1_000_000_000L })
        require(stamps.indices.all { stamps[it] >= 0 && (stamps[it] == 0L || counts[it] > 0) })
        val heads = rows.mapIndexedNotNull { context, row ->
            val weights = array(row).map(::number)
            require(weights.size == WIDTH)
            if (!fresh(stamps[context], nowMillis)) return@mapIndexedNotNull null
            val clean = weights.mapIndexed { i, value -> if (allowedCoefficient(executor, context, i)) value else 0.0 }
            if (clean.all { it == 0.0 }) return@mapIndexedNotNull null
            Json.obj("context" to Json.num(context), "trained_millis" to Json.num(stamps[context]), "weights" to vector(clean))
        }
        Json.obj("schema" to Json.num(SCHEMA), "format" to Json.str(executor.format), "heads" to JsonArray(heads))
            .also { parse(it, executor) }
    }.getOrNull()

    internal fun inspect(prior: JsonObject, executor: Executor): JsonObject {
        parse(prior, executor)
        return Json.parse(Json.write(prior, pretty = false), maxDepth = 8) as JsonObject
    }

    internal fun headCount(prior: JsonObject, executor: Executor): Int = parse(prior, executor).size

    internal fun freshOnly(prior: JsonObject, executor: Executor, nowMillis: Long): JsonObject {
        val heads = parse(prior, executor).filter { fresh(it.trained, nowMillis) }
        require(heads.isNotEmpty())
        return Json.obj(
            "schema" to Json.num(SCHEMA), "format" to Json.str(executor.format),
            "heads" to JsonArray(
                heads.map { head ->
                    Json.obj(
                        "context" to Json.num(head.index), "trained_millis" to Json.num(head.trained),
                        "weights" to vector(head.weights),
                    )
                },
            ),
        ).also { parse(it, executor) }
    }

    fun freshHeadCount(prior: JsonObject, executor: Executor, nowMillis: Long): Int =
        runCatching { parse(prior, executor).count { fresh(it.trained, nowMillis) } }.getOrDefault(0)

    /**
     * Candidate only. A caller supplies a freshly generated, independently
     * verified baseline of the exact executor. No model file is modified.
     * Separate immutable residuals are admitted at inference only after
     * four local observations in the same context and before expiry.
     */
    fun candidate(prior: JsonObject, executor: Executor, baseline: ByteArray, nowMillis: Long): ByteArray? = runCatching {
        val heads = parse(prior, executor).filter { fresh(it.trained, nowMillis) }
        require(heads.isNotEmpty())
        require(baseline.size in 1..PortableServerPrior.MAX_BYTES)
        val local = Json.parse(baseline.decodeToString(throwOnInvalidSequence = true), maxDepth = 8) as JsonObject
        require(local["format"] == JsonString(executor.format) && integer(local["observations"]) == 0L)
        require(
            local.fields.keys == setOf(
                "format", "parameters", "seed", "hidden", "bias", "deep_hidden", "deep_bias",
                "output", "output_bias", "context_bias", "context_observations", "sparse", "observations",
            ),
        )
        val counts = array(local["context_observations"])
        require(counts.size == CONTEXTS && counts.all { integer(it) == 0L })
        require((local["sparse"] as JsonObject).fields.isEmpty())
        val rows = array(local["context_bias"])
        require(
            rows.size == CONTEXTS && rows.all { row ->
                val weights = array(row)
                weights.size == WIDTH && weights.all { number(it) == 0.0 }
            },
        )
        val byContext = heads.filter { head -> head.weights.any { it * PortableServerPrior.WARM_START_FACTOR != 0.0 } }.associateBy { it.index }
        require(byContext.isNotEmpty())
        val result = JsonArray(
            List(CONTEXTS) { index ->
                val head = byContext[index]
                vector(head?.weights?.map { it * PortableServerPrior.WARM_START_FACTOR } ?: List(WIDTH) { 0.0 })
            },
        )
        val timestamps = JsonArray(List(CONTEXTS) { Json.num(byContext[it]?.trained ?: 0L) })
        Json.write(
            JsonObject(
                local.fields + mapOf(
                    "portable_context_bias" to result,
                    "portable_context_trained_millis" to timestamps,
                ),
            ),
            pretty = false,
        ).encodeToByteArray()
            .also { require(it.size <= PortableServerPrior.MAX_BYTES) }
    }.getOrNull()
}

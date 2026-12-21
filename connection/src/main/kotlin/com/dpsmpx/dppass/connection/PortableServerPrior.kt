package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue

/**
 * B2 server MLP transfer contract, independent of Android storage.
 * Schema 1 binds the eight V4 features and six ordered network/transport
 * heads. No seed, sparse weights, identifiers or observation counts.
 * This is a projection/candidate builder, not an installer or archive API.
 */
object PortableServerPrior {
    const val SCHEMA = 1
    const val FORMAT = "dppass-server-mlp-v4"
    const val MAX_BYTES = 1_048_576
    const val MAX_AGE_MILLIS = 7L * 24 * 60 * 60 * 1000
    const val WARM_START_FACTOR = 0.25
    private const val INPUTS = 8
    private const val CONTEXTS = 6
    private val denseKeys = setOf("hidden", "bias", "deep_hidden", "deep_bias", "output", "output_bias")
    private val portableKeys = denseKeys + setOf("schema", "format", "trained_millis")
    private val seedPattern = Regex("[0-9a-f]{16}")

    private fun timestamp(root: JsonObject): Long =
        requireNotNull((root["trained_millis"] as? JsonNumber)?.toLongOrNull())

    private fun fresh(trained: Long, now: Long) =
        trained > 0 && now >= trained && now - trained <= MAX_AGE_MILLIS

    private fun array(value: JsonValue?): List<JsonValue> = (value as JsonArray).items

    private fun number(value: JsonValue): Double =
        (value as JsonNumber).text.toDouble().also { require(it.isFinite() && it in -4.0..4.0) }

    private fun vector(value: JsonValue?, size: Int) {
        val entries = array(value)
        require(entries.size == size)
        entries.forEach { number(it) }
    }

    private fun matrix(value: JsonValue?, rows: Int, cols: Int) {
        val entries = array(value)
        require(entries.size == rows)
        entries.forEach { vector(it, cols) }
    }

    private fun validate(root: JsonObject): Long {
        require(
            root.fields.keys == portableKeys && root["schema"] == Json.num(SCHEMA) &&
                root["format"] == JsonString(FORMAT) && timestamp(root) > 0,
        )
        val first = array(root["hidden"]).size
        val second = array(root["deep_hidden"]).size
        require(first in 8..1024 && second in 0..512)
        val last = if (second > 0) second else first
        matrix(root["hidden"], first, INPUTS)
        vector(root["bias"], first)
        matrix(root["deep_hidden"], second, first)
        vector(root["deep_bias"], second)
        matrix(root["output"], CONTEXTS, last)
        vector(root["output_bias"], CONTEXTS)
        require(Json.write(root, pretty = false).encodeToByteArray().size <= MAX_BYTES)
        return first.toLong() * (INPUTS + 1) +
            second.toLong() * (first + 1) + CONTEXTS.toLong() * (last + 1)
    }

    private fun count(value: JsonValue?): Long =
        requireNotNull((value as? JsonNumber)?.toLongOrNull()).also { require(it in 0..1_000_000_000L) }

    private fun scaled(value: JsonValue, factor: Double): JsonValue = when (value) {
        is JsonArray -> JsonArray(value.items.map { scaled(it, factor) })
        else -> JsonNumber((number(value) * factor).toString())
    }

    /** Caller must verify the local model with its native storage validator first. */
    fun project(raw: ByteArray, nowMillis: Long): JsonObject? = runCatching {
        require(raw.size in 1..MAX_BYTES)
        val local = Json.parse(raw.decodeToString(throwOnInvalidSequence = true), maxDepth = 8) as JsonObject
        require(local["format"] == JsonString(FORMAT) && count(local["observations"]) > 0)
        val counts = array(local["context_observations"]).map(::count)
        require(counts.size == CONTEXTS && counts.any { it > 0 })
        val candidate = JsonObject(
            local.fields.filterKeys { it in denseKeys } + mapOf(
                "schema" to Json.num(SCHEMA), "format" to JsonString(FORMAT),
                "trained_millis" to Json.num(timestamp(local)),
            ),
        )
        validate(candidate)
        require(fresh(timestamp(candidate), nowMillis))
        val output = array(candidate["output"])
        val bias = array(candidate["output_bias"])
        JsonObject(
            candidate.fields + mapOf(
                "output" to JsonArray(output.mapIndexed { i, row -> if (counts[i] > 0) row else scaled(row, 0.0) }),
                "output_bias" to JsonArray(bias.mapIndexed { i, value -> if (counts[i] > 0) value else scaled(value, 0.0) }),
            ),
        ).also { validate(it) }
    }.getOrNull()

    /** Authentication/structure and freshness are separate: an expired model
     * must not prevent recovery of the other archive sections. */
    internal fun inspect(prior: JsonObject): JsonObject {
        validate(prior)
        // Reparse into a private snapshot; callers may have mutable JSON maps.
        return Json.parse(Json.write(prior, pretty = false), maxDepth = 8) as JsonObject
    }

    internal fun trainedMillis(prior: JsonObject): Long = timestamp(prior)

    fun isFresh(prior: JsonObject, nowMillis: Long): Boolean = runCatching {
        validate(prior)
        fresh(timestamp(prior), nowMillis)
    }.getOrDefault(false)

    /** Produce an uninstalled dense-only candidate with zero local evidence. */
    fun coldStart(prior: JsonObject, newSeed: String, nowMillis: Long): ByteArray? = runCatching {
        val budget = validate(prior)
        require(fresh(timestamp(prior), nowMillis))
        require(seedPattern.matches(newSeed))
        val model = JsonObject(
            prior.fields.filterKeys { it in denseKeys } + mapOf(
                "format" to JsonString(FORMAT),
                "parameters" to Json.num(budget),
                "seed" to JsonString(newSeed),
                "output" to scaled(requireNotNull(prior["output"]), WARM_START_FACTOR),
                "output_bias" to scaled(requireNotNull(prior["output_bias"]), WARM_START_FACTOR),
                "context_bias" to JsonArray(emptyList()),
                "context_observations" to JsonArray(List(CONTEXTS) { Json.num(0) }),
                "sparse" to JsonObject(emptyMap()),
                "observations" to Json.num(0),
            ),
        )
        Json.write(model, pretty = false).encodeToByteArray().also { require(it.size <= MAX_BYTES) }
    }.getOrNull()
}

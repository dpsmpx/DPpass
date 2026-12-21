package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject

/** Explicit schema of the generalizing advisor, not per-server observations. */
class PortableAdvisor private constructor(val trainedMillis: Long, private val values: List<Double>) {
    internal fun weights(): List<Double> = values.toList()

    internal fun toJson(): JsonObject = Json.obj(
        "schema" to Json.num(SCHEMA),
        "trained_millis" to Json.num(trainedMillis),
        "weights" to Json.arr(values.map { JsonNumber(it.toString()) }),
    )

    override fun toString(): String = "PortableAdvisor(schema=$SCHEMA)"

    companion object {
        const val SCHEMA = 1
        const val MAX_AGE_MILLIS = 7L * 24 * 60 * 60 * 1000
        const val WARM_START_FACTOR = 0.25

        internal fun fresh(trained: Long, now: Long): Boolean =
            trained >= 0 && now >= trained && now - trained <= MAX_AGE_MILLIS

        internal fun create(trained: Long, weights: List<Double>): PortableAdvisor {
            require(trained >= 0)
            require(weights.size == TransportAdvisor.FEATURES)
            require(weights.all { it.isFinite() && it in -TransportAdvisor.CLAMP..TransportAdvisor.CLAMP })
            require(weights.any { it != 0.0 })
            return PortableAdvisor(trained, weights.toList())
        }

        internal fun parse(value: JsonObject): PortableAdvisor {
            require(value.fields.keys == setOf("schema", "trained_millis", "weights"))
            require(value["schema"] == Json.num(SCHEMA))
            val time = checkNotNull((value["trained_millis"] as JsonNumber).toLongOrNull())
            val items = (value["weights"] as JsonArray).items
            require(items.size == TransportAdvisor.FEATURES)
            return create(time, items.map { (it as JsonNumber).text.toDouble() })
        }
    }
}

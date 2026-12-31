package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import java.util.Base64

/** Неизменный снимок одной операции D-205. Байты журнала и конфигурации не попадают в диагностику. */
internal class ActivationUndo private constructor(
    val bytes: ByteArray,
    val previous: ByteArray?,
    val target: Target,
    private val oldActivation: String,
    private val nextActivation: String,
    private val oldRelated: String,
    private val nextRelated: String,
) {
    /** Путь второй записи задан кодом, из журнала принимаем только известный формат. */
    enum class Target(val format: String, val key: String, val field: String) {
        BOOK("subscription-undo-v1", SubscriptionBook.KEY, "book"),
        POLICY("policy-undo-v1", PolicyStore.KEY, "policy"),
    }

    enum class PairState { OLD, NEW, ACTIVATION_ONLY, UNKNOWN }

    fun classify(activation: ByteArray?, related: ByteArray?): PairState {
        val a = digest(activation)
        val b = digest(related)
        return when {
            a == nextActivation && b == nextRelated -> PairState.NEW
            a == oldActivation && b == oldRelated -> PairState.OLD
            a == nextActivation && b == oldRelated -> PairState.ACTIVATION_ONLY
            else -> PairState.UNKNOWN
        }
    }

    companion object {
        private val HASH = Regex("[0-9a-f]{64}")

        private fun digest(bytes: ByteArray?): String = bytes?.let { Checksums.sha256(it) } ?: "-"

        fun create(target: Target, previous: ByteArray?, activation: ByteArray, related: ByteArray?, candidate: ByteArray): ActivationUndo {
            val old = digest(previous)
            val next = digest(activation)
            val oldRelated = digest(related)
            val newRelated = digest(candidate)
            val doc = Json.obj(
                "format" to Json.str(target.format),
                "previous" to Json.str(previous?.let { Base64.getEncoder().encodeToString(it) } ?: "-"),
                "old_activation" to Json.str(old),
                "new_activation" to Json.str(next),
                "old_${target.field}" to Json.str(oldRelated),
                "new_${target.field}" to Json.str(newRelated),
            )
            return ActivationUndo(Json.write(doc, pretty = false).encodeToByteArray(), previous, target, old, next, oldRelated, newRelated)
        }

        fun decode(bytes: ByteArray): ActivationUndo? {
            val doc = try {
                Json.parse(bytes.decodeToString(throwOnInvalidSequence = true)) as? JsonObject
            } catch (_: Exception) { null } ?: return null
            fun field(name: String): String? = (doc[name] as? JsonString)?.value
            val target = Target.entries.firstOrNull { it.format == field("format") } ?: return null
            val encoded = field("previous") ?: return null
            val previous = try {
                if (encoded == "-") null else Base64.getDecoder().decode(encoded)
            } catch (_: IllegalArgumentException) { return null }
            val old = field("old_activation") ?: return null
            val next = field("new_activation") ?: return null
            val oldRelated = field("old_${target.field}") ?: return null
            val newRelated = field("new_${target.field}") ?: return null
            if (digest(previous) != old || !HASH.matches(next) || !HASH.matches(newRelated) ||
                (oldRelated != "-" && !HASH.matches(oldRelated))
            ) {
                return null
            }
            return ActivationUndo(bytes, previous, target, old, next, oldRelated, newRelated)
        }
    }
}

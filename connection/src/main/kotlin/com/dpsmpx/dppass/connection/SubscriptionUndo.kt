package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import java.util.Base64

/** Неизменный снимок одной операции D-205. Байты журнала и конфигурации не попадают в диагностику. */
internal class SubscriptionUndo private constructor(
    val bytes: ByteArray,
    val previous: ByteArray?,
    private val oldActivation: String,
    private val nextActivation: String,
    private val oldBook: String,
    private val nextBook: String,
) {
    enum class PairState { OLD, NEW, ACTIVATION_ONLY, UNKNOWN }

    fun classify(activation: ByteArray?, book: ByteArray?): PairState {
        val a = digest(activation)
        val b = digest(book)
        return when {
            a == nextActivation && b == nextBook -> PairState.NEW
            a == oldActivation && b == oldBook -> PairState.OLD
            a == nextActivation && b == oldBook -> PairState.ACTIVATION_ONLY
            else -> PairState.UNKNOWN
        }
    }

    companion object {
        private const val FORMAT = "subscription-undo-v1"
        private val HASH = Regex("[0-9a-f]{64}")

        private fun digest(bytes: ByteArray?): String = bytes?.let { Checksums.sha256(it) } ?: "-"

        fun create(previous: ByteArray?, activation: ByteArray, book: ByteArray?, candidate: ByteArray): SubscriptionUndo {
            val old = digest(previous)
            val next = digest(activation)
            val oldBook = digest(book)
            val newBook = digest(candidate)
            val doc = Json.obj(
                "format" to Json.str(FORMAT),
                "previous" to Json.str(previous?.let { Base64.getEncoder().encodeToString(it) } ?: "-"),
                "old_activation" to Json.str(old),
                "new_activation" to Json.str(next),
                "old_book" to Json.str(oldBook),
                "new_book" to Json.str(newBook),
            )
            return SubscriptionUndo(Json.write(doc, pretty = false).encodeToByteArray(), previous, old, next, oldBook, newBook)
        }

        fun decode(bytes: ByteArray): SubscriptionUndo? {
            val doc = try {
                Json.parse(bytes.decodeToString(throwOnInvalidSequence = true)) as? JsonObject
            } catch (_: Exception) { null } ?: return null
            fun field(name: String): String? = (doc[name] as? JsonString)?.value
            if (field("format") != FORMAT) return null
            val encoded = field("previous") ?: return null
            val previous = try {
                if (encoded == "-") null else Base64.getDecoder().decode(encoded)
            } catch (_: IllegalArgumentException) { return null }
            val old = field("old_activation") ?: return null
            val next = field("new_activation") ?: return null
            val oldBook = field("old_book") ?: return null
            val newBook = field("new_book") ?: return null
            if (digest(previous) != old || !HASH.matches(next) || !HASH.matches(newBook) ||
                (oldBook != "-" && !HASH.matches(oldBook))
            ) {
                return null
            }
            return SubscriptionUndo(bytes, previous, old, next, oldBook, newBook)
        }
    }
}

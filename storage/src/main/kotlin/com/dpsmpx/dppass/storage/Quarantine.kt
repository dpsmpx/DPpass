package com.dpsmpx.dppass.storage

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome

/**
 * Карантин (D-06, D-205). Разрешить замену повреждённого документа можно
 * только после сохранения исходных байтов и причины в отдельных записях.
 */
class Quarantine(private val store: BlobStore, private val clock: Clock) {
    fun keep(kind: String, bytes: ByteArray, reason: Diagnostic): Outcome<String> = synchronized(writeLock) {
        val base = "quarantine/$kind-${clock.nowMillis()}"
        val occupied = when (val result = store.keys(base)) {
            is Outcome.Failure -> return result
            is Outcome.Success -> result.value.toSet()
        }
        // Обрыв между записями тоже резервирует имя. У разных экземпляров часы могут совпасть.
        val key = (0..1023).asSequence().map { if (it == 0) base else "$base-$it" }
            .firstOrNull { "$it.data" !in occupied && "$it.reason" !in occupied }
            ?: return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "нет свободного имени в карантине")
        val note = reason.render().encodeToByteArray()
        store.write("$key.data", bytes).let { if (it is Outcome.Failure) return it }
        store.write("$key.reason", note).let { if (it is Outcome.Failure) return it }
        verify("$key.data", bytes).let { if (it is Outcome.Failure) return it }
        verify("$key.reason", note).let { if (it is Outcome.Failure) return it }
        Outcome.Success(key)
    }

    private fun verify(key: String, expected: ByteArray): Outcome<Unit> = when (val result = store.read(key)) {
        is Outcome.Failure -> result
        is Outcome.Success -> if (expected.contentEquals(result.value)) {
            Outcome.Success(Unit)
        } else {
            Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "не удалось подтвердить копию в карантине")
        }
    }

    fun list(): Outcome<List<String>> = when (val k = store.keys("quarantine/")) {
        is Outcome.Failure -> k
        is Outcome.Success -> Outcome.Success(k.value.filter { it.endsWith(".data") }.map { it.removeSuffix(".data") })
    }

    private companion object {
        val writeLock = Any()
    }
}

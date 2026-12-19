package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.Quarantine

/** Хранение списка одной записью (атомарно — от [BlobStore]). */
class RelayStore(private val blobs: BlobStore, private val quarantine: Quarantine) {
    /** Записи нет — пустой список. Не читается — в карантин, список пуст, причина — предупреждением. */
    fun load(): Outcome<List<RelayDevice>> {
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.Success(emptyList())
        }
        return when (val parsed = RelayCodec.read(String(bytes, Charsets.UTF_8))) {
            is Outcome.Success -> parsed
            is Outcome.Failure -> when (val kept = quarantine.keep("relays", bytes, parsed.errors.first())) {
                is Outcome.Failure -> Outcome.Failure(
                    listOf(
                        Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "устройства раздачи не прочитаны и не сохранены в карантин")
                            .copy(causes = parsed.diagnostics + kept.diagnostics),
                    ),
                )
                is Outcome.Success -> when (val w = save(emptyList())) {
                    is Outcome.Failure -> w
                    is Outcome.Success -> Outcome.Success(
                        emptyList(),
                        listOf(
                            Diagnostic.warning(
                                DiagCode.STORAGE_CORRUPTED,
                                "список устройств раздачи не прочитан; исходник в карантине, выполните сопряжение заново",
                            )
                                .copy(causes = parsed.diagnostics),
                        ) + w.diagnostics,
                    )
                }
            }
        }
    }

    fun save(devices: List<RelayDevice>): Outcome<Unit> {
        val text = RelayCodec.write(devices)
        // Даже прямая запись не должна оставить документ, который при запуске уйдёт в карантин.
        if (RelayCodec.read(text).valueOrNull() != devices) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "некорректный список устройств раздачи")
        }
        val bytes = text.encodeToByteArray()
        return try {
            blobs.writeVerified(KEY, bytes)
        } finally {
            bytes.fill(0)
        }
    }

    companion object {
        const val KEY: String = "settings/relays"
    }
}

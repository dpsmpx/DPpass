package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.Quarantine

/** Хранение настроек раздачи одной записью (атомарно — от [BlobStore]). */
class ShareStore(private val blobs: BlobStore, private val quarantine: Quarantine) {
    /** Записи нет — новые случайные настройки (раздача выключена), они и сохраняются. */
    fun load(): Outcome<ShareSettings> {
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return fresh()
        }
        return when (val parsed = ShareCodec.read(String(bytes, Charsets.UTF_8))) {
            is Outcome.Success -> parsed
            is Outcome.Failure -> when (val kept = quarantine.keep("share", bytes, parsed.errors.first())) {
                is Outcome.Failure -> Outcome.Failure(
                    listOf(
                        Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "настройки раздачи не прочитаны и не сохранены в карантин")
                            .copy(causes = parsed.diagnostics + kept.diagnostics),
                    ),
                )
                is Outcome.Success -> when (val f = fresh()) {
                    is Outcome.Failure -> f
                    is Outcome.Success -> Outcome.Success(
                        f.value,
                        listOf(
                            Diagnostic.warning(
                                DiagCode.STORAGE_CORRUPTED,
                                "настройки раздачи не прочитаны; исходник сохранён в карантин, раздача выключена, ключи новые; обновите оба устройства и выполните сопряжение заново",
                            ).copy(causes = parsed.diagnostics),
                        ) + f.diagnostics,
                    )
                }
            }
        }
    }

    fun save(s: ShareSettings): Outcome<Unit> {
        if (!s.validKeys()) return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "ключ раздачи некорректен или повторяется")
        val bytes = ShareCodec.write(s).encodeToByteArray()
        return try {
            blobs.writeVerified(KEY, bytes)
        } finally {
            bytes.fill(0)
        }
    }

    private fun fresh(): Outcome<ShareSettings> {
        val s = ShareSettings.generate()
        return save(s).map { s }
    }

    companion object {
        const val KEY: String = "settings/share"
    }
}

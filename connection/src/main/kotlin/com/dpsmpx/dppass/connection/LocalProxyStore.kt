package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.Quarantine

/** Хранение настроек локального прокси одной записью (атомарно — от [BlobStore]). */
class LocalProxyStore(private val blobs: BlobStore, private val quarantine: Quarantine) {
    /** Записи нет — новые случайные настройки (режим выключен), они и сохраняются. */
    fun load(): Outcome<LocalProxySettings> {
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return fresh()
        }
        return when (val parsed = LocalProxyCodec.read(String(bytes, Charsets.UTF_8))) {
            is Outcome.Success -> parsed
            is Outcome.Failure -> when (val kept = quarantine.keep("local-proxy", bytes, parsed.errors.first())) {
                is Outcome.Failure -> Outcome.Failure(
                    listOf(
                        Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "настройки локального прокси не прочитаны и не сохранены в карантин")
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
                                "настройки локального прокси не прочитаны; исходник сохранён в карантин, режим без VPN выключен, пароль новый",
                            ).copy(causes = parsed.diagnostics),
                        ) + f.diagnostics,
                    )
                }
            }
        }
    }

    fun save(s: LocalProxySettings): Outcome<Unit> {
        if (!LocalProxyCodec.validCredentials(s)) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "некорректные данные входа локального прокси")
        }
        val bytes = LocalProxyCodec.write(s).encodeToByteArray()
        return try {
            blobs.writeVerified(KEY, bytes)
        } finally {
            bytes.fill(0)
        }
    }

    private fun fresh(): Outcome<LocalProxySettings> {
        val settings = LocalProxySettings.generate()
        return save(settings).map { settings }
    }

    companion object {
        const val KEY: String = "settings/local-proxy"
    }
}

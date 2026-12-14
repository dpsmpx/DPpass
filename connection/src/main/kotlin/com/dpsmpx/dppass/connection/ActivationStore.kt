package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ConfigWriter
import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonParseException
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.Quarantine
import java.nio.charset.CharacterCodingException

/**
 * Хранение состояния активации одной записью (атомарность — от
 * [BlobStore]). Конфигурации внутри — документом DPpass с секретами:
 * на Android хранилище шифрованное (D-19).
 */
class ActivationStore(private val blobs: BlobStore, private val quarantine: Quarantine) {
    private val journal = SubscriptionCommitJournal(blobs)

    fun save(s: ActivationState): Outcome<Unit> {
        val ready = journal.requireClear()
        if (ready is Outcome.Failure) return ready
        return saveRelated(encode(s))
    }

    /** В журнал и в хранилище идут одни и те же байты, без повторного обхода конфигураций. */
    internal fun prepareRelated(s: ActivationState, bookBytes: ByteArray): Outcome<ByteArray> {
        val bytes = encode(s)
        return when (val prepared = journal.prepare(bytes, bookBytes)) {
            is Outcome.Failure -> prepared
            is Outcome.Success -> Outcome.Success(bytes)
        }
    }

    internal fun saveRelated(bytes: ByteArray): Outcome<Unit> = blobs.write(KEY, bytes)

    internal fun isPersisted(bytes: ByteArray): Boolean = bytes.contentEquals(blobs.read(KEY).valueOrNull())

    internal fun recoverRelated(): Outcome<Unit> = journal.recover()

    internal fun finishRelated(): Outcome<Unit> = journal.finish()

    private fun encode(s: ActivationState): ByteArray {
        val doc = Json.obj(
            "format" to Json.str("dppass.activation"),
            "format_version" to Json.num(1),
            "next_revision" to Json.num(s.nextRevision),
            "active" to s.active?.let(::record),
            "active_config" to s.activeConfig?.let { ConfigWriter.toJson(it, ConfigWriter.Mode.FULL) },
            "previous" to s.previous?.let(::record),
            "previous_config" to s.previousConfig?.let { ConfigWriter.toJson(it, ConfigWriter.Mode.FULL) },
            "history" to Json.arr(s.history.map(::record)),
        )
        return Json.write(doc, pretty = false).toByteArray(Charsets.UTF_8)
    }

    /** Read-only import admission: no quarantine, no implicit journal recovery. */
    internal fun loadForPortable(): Outcome<ActivationState> {
        val clear = journal.requireClear()
        if (clear is Outcome.Failure) return clear
        val bytes = blobs.read(KEY)
        if (bytes is Outcome.Failure) return bytes
        val raw = bytes.valueOrNull() ?: return Outcome.Success(ActivationState.EMPTY)
        return try {
            parse(raw)
        } catch (_: Exception) {
            Outcome.failure(DiagCode.STORAGE_CORRUPTED, "состояние активации не прошло проверку импорта")
        }
    }

    fun load(): Outcome<ActivationState> {
        val recovered = journal.recover()
        if (recovered is Outcome.Failure) return recovered
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.Success(ActivationState.EMPTY, recovered.diagnostics)
        }
        val parsed = parse(bytes)
        if (parsed is Outcome.Failure) {
            val reason = parsed.errors.first()
            // Начать с пустого можно, только когда исходник сохранён (D-06); не сохранился — читать нечего и писать нельзя.
            val kept = quarantine.keep("activation", bytes, reason)
            if (kept is Outcome.Failure) {
                return Outcome.Failure(
                    listOf(
                        Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "состояние активации не прочитано и не сохранено в карантин")
                            .copy(causes = parsed.diagnostics + kept.diagnostics),
                    ),
                )
            }
            return Outcome.Success(
                ActivationState.EMPTY,
                recovered.diagnostics + listOf(
                    Diagnostic.warning(DiagCode.STORAGE_CORRUPTED, "состояние активации не прочитано; исходник сохранён в карантин, начато с пустого")
                        .copy(causes = parsed.diagnostics),
                ),
            )
        }
        return Outcome.Success(parsed.valueOrNull()!!, recovered.diagnostics + parsed.diagnostics)
    }

    private fun parse(bytes: ByteArray): Outcome<ActivationState> {
        val root = try {
            Json.parse(bytes.decodeToString(throwOnInvalidSequence = true)) as? JsonObject
        } catch (_: CharacterCodingException) {
            return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "состояние активации не в UTF-8", "$")
        } catch (_: JsonParseException) {
            null
        } ?: return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "не JSON-объект")
        if ((root["format"] as? JsonString)?.value != "dppass.activation" || (root["format_version"] as? JsonNumber)?.toIntOrNull() != 1) {
            return Outcome.failure(DiagCode.FORMAT_VERSION_UNSUPPORTED, "неизвестный формат состояния активации")
        }
        // D-205. Нельзя публиковать одну половину пары или применять цель отката как активную.
        fun pair(key: String, role: ActivationStatus): Outcome<SavedRevision?> {
            val configKey = "${key}_config"
            val revision = root[key]
            val document = root[configKey]
            if (revision == null && document == null) return Outcome.Success(null)
            val parsed = (revision as? JsonObject)?.let(::record)
            if (parsed == null || parsed.status != role || parsed.revision <= 0) {
                return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "запись $key отсутствует или некорректна", "$.$key")
            }
            if (document !is JsonObject) {
                return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "нет документа конфигурации $key", "$.$configKey")
            }
            return when (val loaded = ConfigLoader().load(Json.write(document, pretty = false))) {
                is Outcome.Failure -> loaded
                is Outcome.Success -> Outcome.Success(SavedRevision(parsed, loaded.value.ir))
            }
        }
        val active = when (val r = pair("active", ActivationStatus.ACTIVE)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value
        }
        val previous = when (val r = pair("previous", ActivationStatus.SUPERSEDED)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value
        }
        if (previous != null && (active == null || previous.record.revision >= active.record.revision)) {
            return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "нарушен порядок ревизий активации", "$.previous")
        }
        // История — справка: нечитаемая запись пропускается, но с находкой.
        val found = mutableListOf<Diagnostic>()
        val history = (root["history"] as? JsonArray)?.items.orEmpty().mapIndexedNotNull { i, item ->
            val r = (item as? JsonObject)?.let(::record)
            if (r == null) found += Diagnostic.warning(DiagCode.STORAGE_CORRUPTED, "запись истории активаций не читается — пропущена", "$.history[$i]")
            r
        }
        // Номер ревизии не повторяется: без читаемого next_revision (или с меньшим,
        // чем уже выданные) счёт продолжается после самой поздней записи, а не с 1.
        val latest = listOfNotNull(active?.record, previous?.record).plus(history).maxOfOrNull { it.revision } ?: 0
        val stored = (root["next_revision"] as? JsonNumber)?.toLongOrNull()
        val nextRevision = if (stored != null && stored > latest) {
            stored
        } else {
            found += Diagnostic.warning(
                DiagCode.STORAGE_CORRUPTED,
                "next_revision ${if (stored == null) "не читается" else "не больше выданных ревизий"} — счёт продолжен с ${latest + 1}",
                "$.next_revision",
            )
            latest + 1
        }
        return Outcome.Success(
            ActivationState(
                active = active?.record,
                activeConfig = active?.config,
                previous = previous?.record,
                previousConfig = previous?.config,
                history = history,
                nextRevision = nextRevision,
            ),
            found,
        )
    }

    private class SavedRevision(val record: ActivationRecord, val config: ConfigIr)

    private fun record(r: ActivationRecord): JsonObject = Json.obj(
        "revision" to Json.num(r.revision),
        "timestamp" to Json.num(r.timestampMillis),
        "source" to Json.str(r.source),
        "source_checksum" to Json.str(r.sourceChecksum),
        "compiled_checksum" to Json.str(r.compiledChecksum),
        "profile" to Json.str(r.profileId),
        "status" to Json.str(r.status.name),
        "failed_step" to Json.str(r.failedStep?.name),
        "failure" to Json.str(r.failure),
    )

    private fun record(o: JsonObject): ActivationRecord? {
        fun s(k: String) = (o[k] as? JsonString)?.value
        fun n(k: String) = (o[k] as? JsonNumber)?.toLongOrNull()
        return ActivationRecord(
            revision = n("revision") ?: return null,
            timestampMillis = n("timestamp") ?: return null,
            source = s("source") ?: return null,
            sourceChecksum = s("source_checksum") ?: return null,
            compiledChecksum = s("compiled_checksum"),
            profileId = s("profile"),
            status = s("status")?.let { v -> ActivationStatus.entries.firstOrNull { it.name == v } } ?: return null,
            failedStep = s("failed_step")?.let { v -> ActivationStep.entries.firstOrNull { it.name == v } },
            failure = s("failure"),
        )
    }

    companion object {
        const val KEY: String = "activation/state"

        fun checksumOf(ir: ConfigIr): String = Checksums.sha256(ConfigWriter.write(ir, ConfigWriter.Mode.FULL))
    }
}

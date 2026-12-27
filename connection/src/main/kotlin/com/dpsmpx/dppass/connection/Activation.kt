package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ConfigWriter
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Logger
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.engine.BackendBinding
import com.dpsmpx.dppass.engine.BackendCompiler
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.ProxyEngine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

enum class ActivationStatus { ACTIVE, SUPERSEDED, REJECTED, ROLLED_BACK }

/**
 * Шаги активации. [VALIDATION] — сохранённая конфигурация прочитается при
 * следующем запуске: та же проверка, что при восстановлении (D-07).
 */
enum class ActivationStep { VALIDATION, CAPABILITY, COMPILE, BACKEND_VALIDATION, HEALTH_CHECK, COMMIT }

/**
 * Запись истории активаций (D-07): версия, время, источник, контрольная
 * сумма, результат проверки, результат активации, причина отказа.
 */
data class ActivationRecord(
    val revision: Long,
    val timestampMillis: Long,
    val source: String,
    val sourceChecksum: String,
    val compiledChecksum: String?,
    val profileId: String?,
    val status: ActivationStatus,
    val failedStep: ActivationStep?,
    /** Код и сообщение причины отказа (без секретов). */
    val failure: String?,
)

/** Состояние активации целиком — одна атомарная запись в хранилище. */
data class ActivationState(
    val active: ActivationRecord?,
    val activeConfig: ConfigIr?,
    /** Предыдущая активная конфигурация — цель отката. */
    val previous: ActivationRecord?,
    val previousConfig: ConfigIr?,
    val history: List<ActivationRecord>,
    val nextRevision: Long,
) {
    companion object {
        val EMPTY: ActivationState = ActivationState(null, null, null, null, emptyList(), 1)
    }
}

sealed interface ActivationResult {
    val record: ActivationRecord
    val diagnostics: List<Diagnostic>

    data class Activated(
        override val record: ActivationRecord,
        override val diagnostics: List<Diagnostic>,
        /** D-205. При отказе отката подтверждена новая активация со старой книгой. */
        val subscriptionPending: Boolean = false,
    ) : ActivationResult

    /** Отвергнуто; действующая конфигурация не тронута. */
    data class Rejected(override val record: ActivationRecord, override val diagnostics: List<Diagnostic>) : ActivationResult
}

/** Проверка здоровья перед заменой (опционально): запускает ядро на кандидате и смотрит полезную нагрузку. */
fun interface PreActivationCheck {
    suspend fun check(ir: ConfigIr, compiled: CompiledConfig): Outcome<Unit>
}

/**
 * Last-known-good (D-07). Любая смена конфигурации — транзакция:
 * возможности ядра → компиляция → проверка ядром → (здоровье) →
 * фиксация. Только полный успех делает NEW активной; до этого
 * действующая — та, что была. Отказ на любом шаге: NEW → REJECTED с
 * шагом и причиной, OLD остаётся ACTIVE.
 */
class ActivationService(
    private val compiler: BackendCompiler,
    private val engine: ProxyEngine,
    private val store: ActivationStore,
    private val clock: Clock,
    private val historyLimit: Int = 32,
    performanceLog: Logger? = null,
    monotonic: Clock = Clock.MONOTONIC,
) {
    private val backend = BackendBinding(compiler, engine)
    private val timing = ActivationTiming(performanceLog, monotonic)
    private val mutations = Mutex()

    @Volatile
    var state: ActivationState = ActivationState.EMPTY
        private set

    /**
     * Почему писать нельзя: сохранённое состояние не прочитано и не
     * отложено в карантин (ключ хранилища недоступен, сбой чтения) —
     * запись затёрла бы действующую и предыдущую конфигурации и историю
     * (D-07). null — прочитано или отложено.
     */
    private var unreadable: List<Diagnostic>? = null
    private var restored = false

    /** Прочитать сохранённое состояние; повреждённое — в карантин, не «по умолчанию». */
    fun restore(): List<Diagnostic> {
        // Synchronous API retained for desktop callers. A busy lock is not
        // a failed activation: callers should retry later, not alarm the user.
        if (!mutations.tryLock()) return listOf(Diagnostic.info(DiagCode.ACTIVATION_REJECTED, "активация выполняется: восстановление отложено"))
        return try { if (restored && unreadable == null) emptyList() else restoreLocked() } finally { mutations.unlock() }
    }

    /**
     * Android service and activity can start concurrently. Await the same
     * mutation lock used by activate() instead of racing, reading stale
     * state or emitting a spurious ACTIVATION_REJECTED error.
     */
    suspend fun restoreAwaitingActivation(): List<Diagnostic> = mutations.withLock {
        if (restored && unreadable == null) emptyList() else restoreLocked()
    }

    /** D-39. Метаданные или отказ без активации записываются при том же
     * снимке. Порядок блокировок совпадает с фиксацией новой ревизии. */
    internal suspend fun <T> commitSubscriptionCheck(expected: ActivationState, save: () -> Outcome<T>): Outcome<T> = mutations.withLock {
        if (state !== expected) {
            Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "конфигурация изменилась, результат проверки подписки не сохранён")
        } else {
            save()
        }
    }

    private fun restoreLocked(): List<Diagnostic> {
        val r = store.load()
        state = r.valueOrNull() ?: ActivationState.EMPTY
        unreadable = (r as? Outcome.Failure)?.diagnostics
        restored = true
        return r.diagnostics
    }

    /**
     * Перед любой записью: сохранённое должно быть прочитано. Не читали
     * или не прочиталось — ещё попытка (ключ хранилища мог вернуться);
     * находки чтения (например, карантин) идут в результат, а не теряются.
     */
    private fun ensureReadable(): Outcome<Unit> {
        if (restored && unreadable == null) return Outcome.Success(Unit)
        val notes = restoreLocked()
        return unreadable?.let { Outcome.Failure(it) } ?: Outcome.Success(Unit, notes)
    }

    private fun unreadableRejection(what: String, causes: List<Diagnostic>): Diagnostic =
        Diagnostic.error(DiagCode.ACTIVATION_REJECTED, "$what: сохранённое состояние не прочитано — запись затёрла бы его; ничего не записано")
            .copy(causes = causes.filter { it.isError })

    suspend fun activate(
        ir: ConfigIr,
        source: String,
        sourceChecksum: String,
        profileId: ProfileId? = null,
        withTun: Boolean = true,
        preCheck: PreActivationCheck? = null,
        expectedState: ActivationState? = null,
        relatedCommit: (() -> Outcome<Unit>)? = null,
        relatedBookBytes: ByteArray? = null,
        allowPartial: Boolean = false,
    ): ActivationResult {
        val started = timing.now()
        val result = mutations.withLock {
            timing.record(ActivationTiming.Phase.WAIT_LOCK, started)
            activateLocked(
                ir, source, sourceChecksum, profileId, withTun, preCheck, relatedCommit, relatedBookBytes,
                allowPartial = allowPartial, expectedState = expectedState,
            )
        }
        timing.record(
            ActivationTiming.Phase.TOTAL, started,
            if (result is ActivationResult.Activated) ActivationTiming.Outcome.ACTIVATED else ActivationTiming.Outcome.REJECTED,
        )
        return result
    }

    /**
     * Archive activation is intentionally more restrictive than normal
     * activation: only an empty persisted state, no rejection history,
     * no health/network check, no partial-success compensation.
     * Caller holds the subscription mutations lock.
     */
    internal suspend fun restorePortable(
        ir: ConfigIr,
        source: String,
        profileId: ProfileId?,
        bookBytes: ByteArray,
        relatedCommit: () -> Outcome<Unit>,
    ): Outcome<ActivationRecord> = mutations.withLock {
        val existing = store.loadForPortable()
        if (existing is Outcome.Failure) return@withLock existing
        if (existing.diagnostics.isNotEmpty() || existing.valueOrNull() != ActivationState.EMPTY ||
            state != ActivationState.EMPTY
        ) {
            return@withLock Outcome.failure(DiagCode.ACTIVATION_REJECTED, "восстановление профилей требует пустой истории активации")
        }
        restored = true
        unreadable = null
        when (
            val result = activateLocked(
                ir, source, ActivationStore.checksumOf(ir), profileId,
                relatedCommit = relatedCommit, relatedBytes = bookBytes,
                portableRestore = true,
            )
        ) {
            is ActivationResult.Activated -> Outcome.Success(result.record, result.diagnostics)
            is ActivationResult.Rejected -> Outcome.Failure(result.diagnostics)
        }
    }

    /** D-214. Под тем же замком решаем, нужна ли активация вместе с настройками. */
    internal suspend fun changePolicy(
        next: UserPolicy,
        settings: PolicyStore,
        build: (ConfigIr) -> Outcome<ConfigIr>,
    ): Outcome<ActivationResult?> = mutations.withLock {
        val readable = ensureReadable()
        if (readable is Outcome.Failure) return@withLock readable
        val config = state.activeConfig
        val record = state.active
        if (config == null || record == null || config.profiles.isEmpty()) {
            return@withLock settings.save(next).map { null }
        }
        val ir = when (val built = build(config)) {
            is Outcome.Failure -> return@withLock built
            is Outcome.Success -> built.value
        }
        val bytes = settings.encode(next)
        val result = try {
            activateLocked(
                ir, record.source, record.sourceChecksum,
                relatedCommit = { settings.saveRelated(bytes) }, relatedBytes = bytes,
                target = ActivationUndo.Target.POLICY,
            )
        } finally {
            bytes.fill(0)
        }
        if (result is ActivationResult.Rejected && result.record.failedStep == ActivationStep.COMMIT) {
            Outcome.Failure(result.diagnostics)
        } else {
            Outcome.Success(result, readable.diagnostics)
        }
    }

    private suspend fun activateLocked(
        ir: ConfigIr,
        source: String,
        sourceChecksum: String,
        profileId: ProfileId? = null,
        withTun: Boolean = true,
        preCheck: PreActivationCheck? = null,
        relatedCommit: (() -> Outcome<Unit>)? = null,
        relatedBytes: ByteArray? = null,
        target: ActivationUndo.Target = ActivationUndo.Target.BOOK,
        portableRestore: Boolean = false,
        allowPartial: Boolean = false,
        expectedState: ActivationState? = null,
    ): ActivationResult {
        val pid = profileId ?: ir.profiles.firstOrNull()?.id
        fun stale(notes: List<Diagnostic>): ActivationResult.Rejected {
            val reason = Diagnostic.error(DiagCode.ACTIVATION_REJECTED, "активная конфигурация изменилась во время обновления; результат не применён")
            return ActivationResult.Rejected(
                ActivationRecord(
                    state.nextRevision, clock.nowMillis(), source, sourceChecksum, null,
                    profileId?.value, ActivationStatus.REJECTED, ActivationStep.COMMIT, reason.message,
                ),
                notes + reason,
            )
        }
        if (expectedState != null && state !== expectedState) return stale(emptyList())
        val readable = timing.measure(ActivationTiming.Phase.READ_STATE) { ensureReadable() }
        if (readable is Outcome.Failure) {
            val record = ActivationRecord(
                state.nextRevision, clock.nowMillis(), source, sourceChecksum, null, pid?.value,
                ActivationStatus.REJECTED, ActivationStep.COMMIT, readable.errors.firstOrNull()?.let { "${it.code}: ${it.message}" },
            )
            return ActivationResult.Rejected(record, listOf(unreadableRejection("не активировано", readable.diagnostics)))
        }
        // D-213. Восстановление журнала может изменить состояние даже под замком.
        if (expectedState != null && state !== expectedState) return stale(readable.diagnostics)
        val restoreNotes = readable.diagnostics
        val revision = state.nextRevision
        fun reject(step: ActivationStep, diags: List<Diagnostic>, compiled: String? = null): ActivationResult.Rejected {
            val first = diags.firstOrNull { it.isError }
            val record = ActivationRecord(
                revision, clock.nowMillis(), source, sourceChecksum, compiled, pid?.value,
                ActivationStatus.REJECTED, step, first?.let { "${it.code}: ${it.message}" },
            )
            val top = Diagnostic.error(DiagCode.ACTIVATION_REJECTED, "конфигурация не активирована на шаге $step; действующая сохранена")
                .copy(causes = diags.filter { it.isError })
            val notes = listOf(top) + restoreNotes + diags.filter { !it.isError }
            if (portableRestore) return ActivationResult.Rejected(record, notes)
            val history = timing.measure(ActivationTiming.Phase.REJECTION_HISTORY) {
                commit(state.copy(history = trim(state.history + record), nextRevision = revision + 1))
            }
            val saved = when (history) {
                is Outcome.Success -> history.diagnostics
                is Outcome.Failure -> listOf(
                    Diagnostic.warning(DiagCode.STORAGE_WRITE_FAILED, "запись отказа в историю не подтверждена")
                        .copy(causes = history.diagnostics),
                )
            }
            return ActivationResult.Rejected(record, notes + saved)
        }

        if (pid == null) return reject(ActivationStep.CAPABILITY, listOf(Diagnostic.error(DiagCode.PROFILES_EMPTY, "нет ни одного профиля")))
        // Сохраняется только то, что прочитается при следующем запуске (restore —
        // тот же ConfigLoader). Иначе конфигурация работала бы до перезапуска, а
        // потом всё состояние ушло бы в карантин (6 октября 2026 — повтор id в подписке).
        val loadable = timing.measure(ActivationTiming.Phase.VALIDATION) {
            ConfigLoader().load(ConfigWriter.write(ir, ConfigWriter.Mode.FULL))
        }
        if (loadable is Outcome.Failure) return reject(ActivationStep.VALIDATION, loadable.diagnostics)
        val plan = CompilePlan(pid, withTun)
        val caps = timing.measure(ActivationTiming.Phase.CAPABILITY) { backend.check(ir, plan) }
        if (caps.any { it.isError }) return reject(ActivationStep.CAPABILITY, caps)
        val compiled = when (val c = timing.measure(ActivationTiming.Phase.COMPILE) { backend.compile(ir, plan) }) {
            is Outcome.Failure -> return reject(ActivationStep.COMPILE, c.diagnostics)
            is Outcome.Success -> c
        }
        val v = timing.measure(ActivationTiming.Phase.BACKEND_VALIDATION) { backend.validate(compiled.value) }
        if (v is Outcome.Failure) return reject(ActivationStep.BACKEND_VALIDATION, v.diagnostics, compiled.value.checksum)
        // Находки проверки ядром (например, неполная проверка при работающем ядре, D-25) — не теряются.
        val notes = caps + compiled.diagnostics + v.diagnostics
        if (preCheck != null) {
            val h = timing.measure(ActivationTiming.Phase.HEALTH_CHECK) { preCheck.check(ir, compiled.value) }
            if (h is Outcome.Failure) return reject(ActivationStep.HEALTH_CHECK, h.diagnostics, compiled.value.checksum)
        }
        val record = ActivationRecord(
            revision, clock.nowMillis(), source, sourceChecksum, compiled.value.checksum, pid.value,
            ActivationStatus.ACTIVE, null, null,
        )
        val superseded = state.active?.copy(status = ActivationStatus.SUPERSEDED)
        val next = ActivationState(
            active = record,
            activeConfig = ir,
            previous = superseded,
            previousConfig = state.activeConfig,
            history = trim(state.history + listOfNotNull(superseded) + record),
            nextRevision = revision + 1,
        )
        val saved = timing.measure(ActivationTiming.Phase.COMMIT) {
            commitWithRelated(next, relatedCommit, relatedBytes, target, strict = !allowPartial)
        }
        if (saved is Outcome.Failure) {
            // Не удалось сохранить — значит, не активировано: состояние в памяти не меняется.
            return ActivationResult.Rejected(record.copy(status = ActivationStatus.REJECTED, failedStep = ActivationStep.COMMIT), saved.diagnostics)
        }
        return ActivationResult.Activated(
            record, restoreNotes + notes + saved.diagnostics,
            subscriptionPending = saved.valueOrNull() == ActivationUndo.PairState.ACTIVATION_ONLY,
        )
    }

    /**
     * Откат к предыдущей конфигурации: когда новая прошла проверки, но в
     * работе не передаёт данных (L7 «подключено, но пусто»).
     */
    fun rollback(reason: Diagnostic): Outcome<ActivationRecord> {
        if (!mutations.tryLock()) return Outcome.failure(DiagCode.ACTIVATION_REJECTED, "активация выполняется: повторите откат позднее")
        return try { rollbackLocked(reason) } finally { mutations.unlock() }
    }

    private fun rollbackLocked(reason: Diagnostic): Outcome<ActivationRecord> {
        val readable = ensureReadable()
        if (readable is Outcome.Failure) return Outcome.failure(unreadableRejection("откат не выполнен", readable.diagnostics))
        val prev = state.previous
        val prevConfig = state.previousConfig
        val current = state.active
        if (prev == null || prevConfig == null || current == null) {
            return Outcome.failure(DiagCode.NOTHING_TO_ROLL_BACK, "нет предыдущей конфигурации для отката")
        }
        val revision = state.nextRevision
        val rolledBack = current.copy(status = ActivationStatus.ROLLED_BACK, failure = "${reason.code}: ${reason.message}")
        val restored = prev.copy(
            revision = revision,
            timestampMillis = clock.nowMillis(),
            source = "rollback:${current.revision}",
            status = ActivationStatus.ACTIVE,
        )
        val next = ActivationState(restored, prevConfig, null, null, trim(state.history + rolledBack + restored), revision + 1)
        return when (val s = commit(next)) {
            is Outcome.Failure -> s
            is Outcome.Success -> Outcome.Success(
                restored,
                listOf(Diagnostic.warning(DiagCode.ROLLED_BACK_TO_LAST_KNOWN_GOOD, "возврат к ревизии ${prev.revision}: ${reason.code}")) +
                    readable.diagnostics + s.diagnostics,
            )
        }
    }

    /**
     * Под замком активации сохраняем журнал и обе записи. При отказе записи
     * второй записи сверяем пару до отката. Публикация одной подтверждённой
     * активации допустима только при обычном обновлении (D-205, D-212).
     */
    private fun commitWithRelated(
        next: ActivationState,
        related: (() -> Outcome<Unit>)?,
        relatedBytes: ByteArray?,
        target: ActivationUndo.Target,
        strict: Boolean,
    ): Outcome<ActivationUndo.PairState> {
        if (related == null) return commit(next).map { ActivationUndo.PairState.NEW }
        if (relatedBytes == null) return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "нет снимка связанной записи")
        return publish(next, store.commitRelated(next, relatedBytes, related, target, strict))
    }

    private fun trim(h: List<ActivationRecord>): List<ActivationRecord> = h.takeLast(historyLimit)

    private fun commit(next: ActivationState): Outcome<Unit> = publish(next, store.save(next))

    /** D-212, D-216. Проверка могла прерваться после записи. До следующего изменения перечитываем хранилище. */
    private fun <T> publish(next: ActivationState, result: Outcome<T>): Outcome<T> {
        when (result) {
            is Outcome.Success -> state = next
            is Outcome.Failure -> {
                unreadable = result.diagnostics
                restored = false
            }
        }
        return result
    }
}

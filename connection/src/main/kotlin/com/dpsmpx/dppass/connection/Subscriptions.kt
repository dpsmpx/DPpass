package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.Ids
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.Quarantine
import com.dpsmpx.dppass.subscriptions.DeviceId
import com.dpsmpx.dppass.subscriptions.FetchPolicy
import com.dpsmpx.dppass.subscriptions.InlineSubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.RoutingBinding
import com.dpsmpx.dppass.subscriptions.SourceFetcher
import com.dpsmpx.dppass.subscriptions.Subscription
import com.dpsmpx.dppass.subscriptions.SubscriptionCodec
import com.dpsmpx.dppass.subscriptions.SubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.SubscriptionHttpsTarget
import com.dpsmpx.dppass.subscriptions.SubscriptionSource
import com.dpsmpx.dppass.subscriptions.SubscriptionUpdater
import com.dpsmpx.dppass.subscriptions.SubscriptionsState
import com.dpsmpx.dppass.subscriptions.UpdateResult
import com.dpsmpx.dppass.subscriptions.UpdateSchedule
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID

/**
 * Хранение подписок одной записью `subscriptions/state` (D-36):
 * атомарно (от [BlobStore]), в зашифрованном хранилище на устройстве
 * (D-19). Не прочиталось — исходник уходит в карантин, а не затирается.
 */
class SubscriptionBook(private val blobs: BlobStore, private val quarantine: Quarantine) {
    fun load(): Outcome<SubscriptionsState> {
        // A cold reader must not cache either side of an interrupted commit.
        // Activation restore owns recovery; book readers never undo a live write.
        val ready = SubscriptionCommitJournal(blobs).requireClear()
        if (ready is Outcome.Failure) return ready
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.Success(SubscriptionsState.EMPTY)
        }
        return when (val parsed = SubscriptionCodec.read(String(bytes, Charsets.UTF_8))) {
            is Outcome.Success -> parsed
            is Outcome.Failure -> when (val kept = quarantine.keep("subscriptions", bytes, parsed.errors.first())) {
                is Outcome.Failure -> Outcome.Failure(
                    listOf(
                        Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "подписки не прочитаны и не сохранены в карантин")
                            .copy(causes = parsed.diagnostics + kept.diagnostics),
                    ),
                )
                is Outcome.Success -> Outcome.Success(
                    SubscriptionsState.EMPTY,
                    listOf(
                        Diagnostic.warning(DiagCode.STORAGE_CORRUPTED, "подписки не прочитаны; исходник сохранён в карантин, начато с пустого")
                            .copy(causes = parsed.diagnostics),
                    ),
                )
            }
        }
    }

    /** Import never quarantines or overwrites an unreadable book. */
    internal fun loadForPortable(): Outcome<SubscriptionsState> {
        val clear = SubscriptionCommitJournal(blobs).requireClear()
        if (clear is Outcome.Failure) return clear
        val read = blobs.read(KEY)
        if (read is Outcome.Failure) return read
        val bytes = read.valueOrNull() ?: return Outcome.Success(SubscriptionsState.EMPTY)
        return try {
            SubscriptionCodec.read(bytes.decodeToString(throwOnInvalidSequence = true))
        } catch (_: Exception) {
            Outcome.failure(DiagCode.STORAGE_CORRUPTED, "книга подписок не прошла проверку импорта")
        }
    }

    fun save(state: SubscriptionsState): Outcome<Unit> {
        val ready = SubscriptionCommitJournal(blobs).requireClear()
        if (ready is Outcome.Failure) return ready
        return saveRelated(encode(state))
    }

    internal fun encode(state: SubscriptionsState): ByteArray = SubscriptionCodec.write(state).toByteArray(Charsets.UTF_8)

    internal fun saveRelated(bytes: ByteArray): Outcome<Unit> = blobs.write(KEY, bytes)

    companion object {
        const val KEY: String = "subscriptions/state"
    }
}

/**
 * Записи последнего разобранного ответа поставщика, которые не стали
 * серверами (этап 4, «Объяснимость»): запись не разобрана
 * (`SUBSCRIPTION_ENTRY_SKIPPED`, причина — в `causes`) или ядро её не
 * выражает (`PROFILE_EXCLUDED_UNSUPPORTED`). В сообщениях — имена серверов и
 * параметров, не ссылки. Только в памяти процесса: формат хранения подписок
 * не меняется (D-06); после перезапуска список появится со следующим
 * обновлением.
 */
data class SkippedEntries(val atMillis: Long, val entries: List<Diagnostic>) {
    companion object {
        val CODES: Set<DiagCode> = setOf(DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, DiagCode.PROFILE_EXCLUDED_UNSUPPORTED)

        /**
         * Из итога обновления. Тело разобрано — его пропуски (и пустой список,
         * если пропусков нет); тело не менялось или не загрузилось — null:
         * прежний список остаётся в силе. Отказ, при котором тело разобрано
         * (все записи пропущены), — тоже пропуски.
         */
        fun of(update: UpdateResult, atMillis: Long): SkippedEntries? {
            val entries = update.diagnostics.filter { it.code in CODES }
            return when (update) {
                is UpdateResult.Ready -> SkippedEntries(atMillis, entries)
                is UpdateResult.Unchanged -> null
                is UpdateResult.Failed -> if (entries.isEmpty()) null else SkippedEntries(atMillis, entries)
            }
        }
    }
}

/**
 * Итог обновления подписки: что вернул конвейер и, если дошло, как прошла
 * активация; [before] и [after] — активная конфигурация до и после.
 */
data class SubscriptionRun(
    val subscription: Subscription,
    val update: UpdateResult,
    val activation: ActivationResult?,
    val before: ConfigIr? = null,
    val after: ConfigIr? = null,
    /** Находки слоя подключения о самом ответе: профиль поставщика не разобран (D-94). */
    val notes: List<Diagnostic> = emptyList(),
) {
    val applied: Boolean get() = activation is ActivationResult.Activated
    val diagnostics: List<Diagnostic> get() = update.diagnostics + notes + activation?.diagnostics.orEmpty()

    /**
     * Нужно ли переподключать поднятый туннель (D-39): только если новые
     * серверы применены, а подключённого сервера больше нет или он
     * изменился. Неизменный сервер — соединения не рвутся.
     */
    fun needsReconnect(connected: ProfileId?): Boolean {
        if (!applied || connected == null) return false
        val now = after?.profile(connected) ?: return true
        return before?.profile(connected) != now
    }
}

/**
 * Подписки в приложении (D-36): список, добавление, идентификатор
 * устройства (D-33), обновление с активацией. Состояние читается один
 * раз и дальше меняется только через запись: что не сохранено, того нет.
 */
class SubscriptionService(
    private val book: SubscriptionBook,
    private val core: DPpassCore,
    private val clock: Clock,
) {
    @Volatile
    private var cached: SubscriptionsState? = null
    private val mutations = Mutex()
    private val backgroundRefresh = Mutex()

    /** Пропущенные записи последнего разбора каждой подписки — в памяти процесса ([SkippedEntries]). */
    private val skipped = java.util.concurrent.ConcurrentHashMap<SubscriptionId, SkippedEntries>()

    /** Что из последнего разобранного ответа поставщика не стало серверами; null — в этом запуске не разбирался. */
    fun skipped(id: SubscriptionId): SkippedEntries? = skipped[id]

    @Synchronized
    fun state(): Outcome<SubscriptionsState> = cached?.let { Outcome.Success(it) } ?: book.load().also { r ->
        if (r is Outcome.Success) cached = r.value
    }

    private fun commit(next: SubscriptionsState): Outcome<SubscriptionsState> = when (val w = book.save(next)) {
        is Outcome.Failure -> w
        is Outcome.Success -> Outcome.Success(next.also { cached = it })
    }

    /**
     * Explicit encrypted export; snapshot selection is serialized with
     * subscription mutations, expensive password derivation is outside the lock.
     */
    fun exportPortable(
        password: CharArray,
        includeRegistration: Boolean,
        selected: ProfileId?,
        sourceIds: Set<SubscriptionId>? = null,
        includeAcceptedConfig: Boolean = true,
        includeServiceProfiles: Boolean = false,
        preferences: PortablePreferences? = null,
        includeAdvisor: Boolean = false,
        serviceProfileIds: Set<String>? = null,
        serviceProfileRevision: Long? = null,
        serverPrior: com.dpsmpx.dppass.core.JsonObject? = null,
        contextPriors: Map<PortableContextPrior.Executor, com.dpsmpx.dppass.core.JsonObject> = emptyMap(),
    ): Outcome<ByteArray> {
        val requestedProfiles = serviceProfileIds?.toSet()
        if ((requestedProfiles != null && (!includeServiceProfiles || requestedProfiles.isEmpty() || serviceProfileRevision == null)) ||
            (requestedProfiles == null && serviceProfileRevision != null)
        ) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "недопустимый выбор профилей для экспорта")
        }
        val ids = sourceIds?.toSet()
        val snapshot = mutate {
            state().map { it to core.activation.state }
        }
        if (snapshot is Outcome.Failure) return snapshot
        val (subscriptions, activation) = checkNotNull(snapshot.valueOrNull())
        val serviceProfiles = if (includeServiceProfiles) {
            val read = core.serviceProfiles.state()
            if (read is Outcome.Failure) return read
            val current = checkNotNull(read.valueOrNull())
            if (requestedProfiles == null) {
                current.profiles
            } else {
                val chosen = current.profiles.filter { it.id in requestedProfiles }
                if (current.revision != serviceProfileRevision || chosen.size != requestedProfiles.size) {
                    return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "выбор профилей изменился; повторите экспорт")
                }
                chosen
            }
        } else {
            null
        }
        val nowMillis = clock.nowMillis()
        val advisor = if (includeAdvisor) {
            core.stability.portableAdvisor(nowMillis)
                ?: return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "нет свежей совместимой модели для экспорта")
        } else {
            null
        }
        return PortableSubscriptionArchive.export(
            subscriptions, activation, selected, includeRegistration, password, ids, includeAcceptedConfig, serviceProfiles, preferences, advisor,
            serverPrior, nowMillis, contextPriors,
        )
    }

    /** Always inspect the persisted book again under the mutation lock. */
    private fun portableCurrent(): Outcome<SubscriptionsState> {
        val read = book.loadForPortable()
        if (read is Outcome.Failure) return read
        val current = checkNotNull(read.valueOrNull())
        if (read.diagnostics.isNotEmpty() || (cached != null && cached != current)) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "книга подписок изменилась или недоступна")
        }
        return Outcome.Success(current)
    }

    /** Source-only import, no activation, no fetch, no replacement. */
    fun restorePortableSources(
        preview: PortableSubscriptionPreview,
        mode: PortableRegistrationMode,
        registrationIds: Set<SubscriptionId>? = null,
    ): Outcome<SubscriptionsState> = mutate {
        when (val current = portableCurrent()) {
            is Outcome.Failure -> current
            is Outcome.Success -> {
                if (current.value != SubscriptionsState.EMPTY) {
                    Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "восстановление требует пустой книги подписок")
                } else {
                    when (val restored = PortableSubscriptionArchive.restoredSources(preview, mode, registrationIds)) {
                        is Outcome.Failure -> restored
                        is Outcome.Success -> commit(restored.value)
                    }
                }
            }
        }
    }

    /** Explicit append-only conflict policy. Existing records stay byte-for-byte equivalent. */
    fun mergePortableSources(
        preview: PortableSubscriptionPreview,
        mode: PortableRegistrationMode,
        registrationIds: Set<SubscriptionId>? = null,
    ): Outcome<PortableMergeResult> = mutate {
        val read = portableCurrent()
        if (read is Outcome.Failure) return@mutate read
        val current = checkNotNull(read.valueOrNull())
        val restored = PortableSubscriptionArchive.restoredSources(preview, mode, registrationIds)
        if (restored is Outcome.Failure) return@mutate restored
        val incoming = checkNotNull(restored.valueOrNull())
        val additions = mutableListOf<Subscription>()
        var skippedCount = 0
        for (sub in incoming.items) {
            val sameId = current.find(sub.id)
            if (sameId != null && sameId.source != sub.source) {
                return@mutate Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "конфликт идентификаторов подписок; ничего не изменено")
            }
            if (current.items.any { it.source == sub.source }) {
                skippedCount++
                continue
            }
            if (sub.deviceId != null && (current.items + additions).any { it.deviceId == sub.deviceId }) {
                return@mutate Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "конфликт регистрации подписки; ничего не изменено")
            }
            additions += sub
        }
        if (current.items.size + additions.size > MAX_SUBSCRIPTIONS) {
            return@mutate Outcome.failure(DiagCode.LIMIT_EXCEEDED, "превышен предел подписок")
        }
        if (additions.isEmpty()) return@mutate Outcome.Success(PortableMergeResult(0, skippedCount))
        commit(current.copy(items = current.items + additions)).map { PortableMergeResult(additions.size, skippedCount) }
    }

    /**
     * Restore the accepted configuration only on a fresh installation.
     * Explicit UI confirmation of routing/DNS policy is required by the
     * caller. This does not start a VPN or perform a provider request.
     */
    suspend fun restorePortableWithConfig(
        preview: PortableSubscriptionPreview,
        mode: PortableRegistrationMode,
        registrationIds: Set<SubscriptionId>? = null,
    ): Outcome<PortableRestoreResult> = mutations.withLock {
        val current = portableCurrent()
        if (current is Outcome.Failure) return@withLock current
        if (current.valueOrNull() != SubscriptionsState.EMPTY) {
            return@withLock Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "восстановление профилей требует пустой книги подписок")
        }
        val ir = preview.accepted
            ?: return@withLock Outcome.failure(DiagCode.PROFILES_EMPTY, "в архиве нет принятой конфигурации")
        val id = preview.acceptedSubscription
            ?: return@withLock Outcome.failure(DiagCode.PROFILES_EMPTY, "в архиве нет источника принятой конфигурации")
        val restored = PortableSubscriptionArchive.restoredSources(preview, mode, registrationIds)
        if (restored is Outcome.Failure) return@withLock restored
        val next = checkNotNull(restored.valueOrNull()).copy(activeId = id)
        val bytes = book.encode(next)
        try {
            val activated = core.activation.restorePortable(
                ir, PortableSubscriptionArchive.restoredSource(id), preview.selectedProfile, bytes,
            ) { book.saveRelated(bytes) }
            if (activated is Outcome.Failure) return@withLock activated
            cached = next
            Outcome.Success(
                PortableRestoreResult(next.items.size, ir.profiles.size, preview.selectedProfile),
                activated.diagnostics,
            )
        } finally {
            bytes.fill(0)
        }
    }

    /**
     * Новая подписка по адресу `https://…`. Ничего не загружает: это делает
     * [refresh]. Без имени — имя по хосту адреса.
     */
    fun add(url: String, name: String?): Outcome<Subscription> {
        val trimmed = url.trim()
        if (!isSubscriptionUrl(trimmed)) {
            return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, URL_RULE)
        }
        val given = name?.let(::cleanName)?.takeIf { it.isNotEmpty() }
        if (given != null && !isValidName(given)) return invalidName()
        return insert(given ?: hostOf(trimmed), SubscriptionSource.Url(Secret(trimmed)), byUser = given != null)
    }

    /**
     * «Свои серверы» (D-42): ссылки или их список в base64, вставленные
     * пользователем. Хранятся как тело подписки и разбираются тем же
     * конвейером без сети; [refresh] применяет их.
     */
    fun addInline(body: String, name: String): Outcome<Subscription> {
        val text = body.trim()
        if (text.isEmpty()) return Outcome.failure(DiagCode.SUBSCRIPTION_EMPTY, "нечего добавить: текст пуст")
        if (text.toByteArray(Charsets.UTF_8).size > FetchPolicy().maxBytes) {
            return Outcome.failure(DiagCode.SUBSCRIPTION_TOO_LARGE, "больше ${FetchPolicy().maxBytes} байт")
        }
        val given = cleanName(name)
        val n = given.ifEmpty { "DPpass" }
        if (!isValidName(n)) return invalidName()
        // Без сети обновлять нечего: автообновление своим серверам не нужно.
        return insert(n, SubscriptionSource.Inline(Secret(text)), autoUpdate = false, byUser = given.isNotEmpty())
    }

    private fun insert(name: String, source: SubscriptionSource, autoUpdate: Boolean = true, byUser: Boolean): Outcome<Subscription> =
        mutate { insertLocked(name, source, autoUpdate, byUser) }

    private fun insertLocked(name: String, source: SubscriptionSource, autoUpdate: Boolean, byUser: Boolean): Outcome<Subscription> {
        val current = when (val s = state()) {
            is Outcome.Failure -> return s
            is Outcome.Success -> s.value
        }
        if (current.items.size >= MAX_SUBSCRIPTIONS) {
            return Outcome.failure(DiagCode.LIMIT_EXCEEDED, "подписок больше $MAX_SUBSCRIPTIONS")
        }
        // Never intentionally recycle a removed subscription's identity:
        // activation history, profile IDs and reminder actions outlive deletion.
        // Keep existing persisted IDs unchanged; the prefix plus UUID and the
        // link-derived profile suffix fit the domain's 64-character limit.
        val id = generateSequence { SubscriptionId("s-" + UUID.randomUUID()) }
            .take(8)
            .firstOrNull { candidate -> current.find(candidate) == null }
            ?: return Outcome.failure(DiagCode.LIMIT_EXCEEDED, "не удалось назначить идентификатор подписки")
        require(Ids.isValid(id.value))
        val base = Subscription(id, name, source, nameByUser = byUser)
        val sub = if (autoUpdate) base else base.copy(updatePolicy = base.updatePolicy.copy(intervalMinutes = null))
        return commit(current.copy(items = current.items + sub)).map { sub }
    }

    fun rename(id: SubscriptionId, name: String): Outcome<SubscriptionsState> {
        val n = cleanName(name)
        if (n.isEmpty() || !isValidName(n)) return invalidName()
        // Переименование — выбор пользователя: с ним название поставщика больше не показывается (D-53).
        return edit { st -> st.copy(items = st.items.map { if (it.id == id) it.copy(name = n, nameByUser = true) else it }) }
    }

    /** An offline archive snapshot is not a successful provider response. */
    fun isRestoredSnapshot(id: SubscriptionId): Boolean {
        val activation = core.activation.state
        return activation.activeConfig != null && activation.active?.source == PortableSubscriptionArchive.restoredSource(id)
    }

    /** Source-only imports and snapshots start in manual-only mode. */
    private fun needsManualRefresh(sub: Subscription): Boolean =
        sub.source is SubscriptionSource.Url && sub.lastSuccessful == null &&
            (sub.updatePolicy.intervalMinutes == null || isRestoredSnapshot(sub.id))

    fun requiresManualRefreshBeforeAutoUpdate(id: SubscriptionId): Boolean =
        state().valueOrNull()?.find(id)?.let(::needsManualRefresh) == true

    /** Срок автообновления (D-39): null — только вручную. */
    fun setUpdateInterval(id: SubscriptionId, minutes: Long?): Outcome<SubscriptionsState> = mutate {
        when (val current = state()) {
            is Outcome.Failure -> current
            is Outcome.Success -> {
                val sub = current.value.find(id)
                if (minutes != null && sub != null && needsManualRefresh(sub)) {
                    Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "сначала успешно обновите и примените подписку вручную")
                } else {
                    commit(
                        current.value.copy(
                            items = current.value.items.map {
                                if (it.id == id) it.copy(updatePolicy = it.updatePolicy.copy(intervalMinutes = minutes)) else it
                            },
                        ),
                    )
                }
            }
        }
    }

    fun remove(id: SubscriptionId): Outcome<SubscriptionsState> = edit { st ->
        st.copy(items = st.items.filter { it.id != id }, activeId = st.activeId?.takeIf { it != id })
    }.also { if (it is Outcome.Success) skipped.remove(id) }

    /** Идентификатор устройства для этой подписки (D-33): включить — новое случайное значение, выключить — забыть. */
    fun setDeviceId(id: SubscriptionId, enabled: Boolean): Outcome<SubscriptionsState> = edit { st ->
        st.copy(items = st.items.map { if (it.id == id) it.copy(deviceId = if (enabled) it.deviceId ?: DeviceId.generate() else null) else it })
    }

    /** Сброс: новое случайное значение; для поставщика это новое устройство (D-33). */
    fun resetDeviceId(id: SubscriptionId): Outcome<SubscriptionsState> = edit { st ->
        st.copy(items = st.items.map { if (it.id == id && it.deviceId != null) it.copy(deviceId = DeviceId.generate()) else it })
    }

    private inline fun <T> mutate(block: () -> Outcome<T>): Outcome<T> {
        if (!mutations.tryLock()) return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "обновление применяется: повторите изменение после его завершения")
        return try { block() } finally { mutations.unlock() }
    }

    private fun edit(change: (SubscriptionsState) -> SubscriptionsState): Outcome<SubscriptionsState> = mutate {
        when (val current = state()) {
            is Outcome.Failure -> current
            is Outcome.Success -> commit(change(current.value))
        }
    }

    /**
     * Загрузить и применить подписку: её серверы становятся серверами
     * активной конфигурации, маршрутизация и DNS — своего документа, если он
     * действует, иначе политики пользователя (D-38). Подписка, которая
     * сейчас не применена, загружается заново, даже если тело не
     * изменилось: её серверов нигде, кроме ответа поставщика, нет. Свои
     * серверы (D-42) разбираются без сети.
     *
     * [force] — загрузить заново и применённую; [binding] — привязка, с
     * которой загрузить (D-98): записывается, только если ревизия
     * активирована, иначе остаётся прежняя.
     */
    suspend fun refresh(
        id: SubscriptionId,
        fetcher: SubscriptionFetcher,
        appVersion: String,
        force: Boolean = false,
        binding: RoutingBinding? = null,
    ): Outcome<SubscriptionRun> {
        val st = when (val s = state()) {
            is Outcome.Failure -> return s
            is Outcome.Success -> s.value
        }
        return refreshSnapshot(st, id, fetcher, appVersion, force, binding)
    }

    private suspend fun refreshSnapshot(
        st: SubscriptionsState,
        id: SubscriptionId,
        fetcher: SubscriptionFetcher,
        appVersion: String,
        force: Boolean = false,
        binding: RoutingBinding? = null,
        expectedActivation: ActivationState? = null,
    ): Outcome<SubscriptionRun> {
        val sub = st.find(id) ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "нет подписки $id")
        // The book can still point at a subscription after importing an own
        // document, rolling back, or a failed book write after activation.
        // An identical body is only a metadata update if that exact accepted
        // source revision is actually active, not merely recorded in the book.
        val fetched = if (!force && acceptedRevisionActive(st, sub, core.activation.state)) {
            sub
        } else {
            sub.copy(lastSuccessful = null)
        }
        val forUpdate = binding?.let { fetched.copy(binding = it) } ?: fetched
        val source = SourceFetcher(network = fetcher, inline = InlineSubscriptionFetcher(clock))
        val update = SubscriptionUpdater(source, clock, appVersion).update(forUpdate, core.profileFilter())
        return mutations.withLock {
            val latest = when (val current = state()) {
                is Outcome.Failure -> return@withLock current
                is Outcome.Success -> current.value
            }
            // The cached snapshot is replaced on every successful commit.
            // Equality alone misses an edit followed by a revert (ABA).
            if (latest !== st) {
                return@withLock Outcome.failure(
                    DiagCode.SUBSCRIPTION_FETCH_FAILED,
                    "подписки изменились во время загрузки: результат не применён, повторите обновление",
                )
            }
            if (expectedActivation != null && core.activation.state !== expectedActivation) {
                return@withLock Outcome.failure(
                    DiagCode.SUBSCRIPTION_FETCH_FAILED,
                    "активная конфигурация изменилась во время фонового обновления; результат не применён",
                )
            }
            if (update is UpdateResult.Unchanged && !acceptedRevisionActive(latest, sub, core.activation.state)) {
                return@withLock Outcome.failure(
                    DiagCode.SUBSCRIPTION_FETCH_FAILED,
                    "активная ревизия изменилась во время загрузки; повторите применение подписки",
                )
            }
            currentCoroutineContext().ensureActive()
            applyRefresh(latest, sub, update, binding, expectedActivation)
        }
    }

    private suspend fun applyRefresh(
        st: SubscriptionsState,
        sub: Subscription,
        update: UpdateResult,
        binding: RoutingBinding?,
        expectedActivation: ActivationState? = null,
    ): Outcome<SubscriptionRun> {
        val id = sub.id
        core.subscriptionNotes(update)
        SkippedEntries.of(update, clock.nowMillis())?.let { skipped[id] = it }
        val before = core.activation.state.activeConfig
        val notes = mutableListOf<Diagnostic>()
        var accepted: Subscription? = null
        var relatedFailure: Outcome.Failure? = null
        val (next, activation) = when (update) {
            is UpdateResult.Ready -> {
                val c = update.candidate
                // Профиль поставщика (D-94) принимается с ревизией; не разобран — остаются прежние списки.
                val parsed = c.providerProfile?.let(core::parseProviderProfile)
                if (parsed is Outcome.Failure) {
                    notes += Diagnostic.warning(
                        DiagCode.SUBSCRIPTION_METADATA_INVALID,
                        "routing: профиль маршрутизации поставщика не разобран — списки поставщика остались прежними",
                    ).copy(causes = parsed.errors)
                }
                val withProfile = c.subscription.withProviderProfile(c.providerProfile.takeIf { parsed is Outcome.Success }, c.revision.fetchedAtMillis)
                // Маршрутизация и DNS — своего документа, если он действует, иначе — политики
                // (D-38) со списками поставщика этой подписки, если они включены (D-94).
                val lists = core.providerListsOf(withProfile)
                val base = core.userPolicy.baseFor(core.activation.state, lists)
                // Привязанные маршрутизация и DNS поставщика (D-98) — со своими настройками поверх.
                val policy = core.userPolicy.currentOrDefault()
                ProviderPolicy.notTaken(c.providerRouting, policy)?.let(notes::add)
                val layered = c.copy(
                    subscription = withProfile,
                    providerRouting = c.providerRouting?.let { ProviderPolicy.routing(it, policy, lists) },
                    providerDns = c.providerDns?.let { ProviderPolicy.dns(it, policy, lists) },
                )
                val candidate = withProfile.recordSuccess(c.revision, c.metadata)
                    .copy(lastCheckedMillis = clock.nowMillis(), providerPolicyOffered = c.offersPolicy)
                val candidateBook = st.copy(items = st.items.map { if (it.id == id) candidate else it }, activeId = id)
                val candidateBytes = book.encode(candidateBook)
                val (s, a) = core.activateSubscription(base, layered, expectedActivation, relatedBookBytes = candidateBytes, relatedCommit = {
                    val written = try {
                        book.saveRelated(candidateBytes)
                    } catch (_: Exception) {
                        Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "книга подписок не сохранена")
                    }
                    when (written) {
                        is Outcome.Success -> {
                            cached = candidateBook
                            accepted = candidate
                            Outcome.Success(Unit, written.diagnostics)
                        }
                        is Outcome.Failure -> {
                            relatedFailure = written
                            written
                        }
                    }
                })
                when (a) {
                    is ActivationResult.Activated -> accepted ?: sub
                    // Ревизия не применена — и профиль её не принят (D-08).
                    is ActivationResult.Rejected -> s.copy(providerProfile = sub.providerProfile, previousProviderProfile = sub.previousProviderProfile)
                } to a
            }
            is UpdateResult.Unchanged -> update.subscription.copy(lastCheckedMillis = clock.nowMillis()) to null
            is UpdateResult.Failed -> update.subscription to null
        }
        // Successful activation already wrote the book under the activation
        // mutex. If compensation also failed, expose actual activation so the
        // caller can reconnect, while retaining the last persisted subscription.
        if (activation is ActivationResult.Activated) {
            notes.forEach(core.log::diagnostic)
            activation.diagnostics.filter { it.code == DiagCode.STORAGE_WRITE_FAILED }.forEach(core.log::diagnostic)
            return Outcome.Success(SubscriptionRun(next, update, activation, before, core.activation.state.activeConfig, notes))
        }
        relatedFailure?.let { return it }
        // Неудача не стирает прошлую удачную ревизию (D-08): у переданной копии её могло не быть.
        val restored = if (next.lastSuccessful == null) next.copy(lastSuccessful = sub.lastSuccessful) else next
        // Привязка (D-98) — только с активированной ревизией.
        val kept = if (binding != null) restored.copy(binding = sub.binding) else restored
        val saved = commit(st.copy(items = st.items.map { if (it.id == id) kept else it }))
        if (saved is Outcome.Failure) return saved
        notes.forEach(core.log::diagnostic)
        return Outcome.Success(SubscriptionRun(kept, update, activation, before, core.activation.state.activeConfig, notes))
    }

    /**
     * Списки поставщика у подписки [id] — включить или выключить (D-94).
     * Включает пользователь, увидев, что в них (D-11: окно подтверждения —
     * в оболочке); дальше они обновляются вместе с подпиской. Подписка
     * применена — смена политики с новыми списками: отказ активации — отказ
     * смены, согласие не записывается.
     */
    suspend fun setUseProviderLists(id: SubscriptionId, use: Boolean): Outcome<ActivationResult?> =
        mutations.withLock { setUseProviderListsLocked(id, use) }

    private suspend fun setUseProviderListsLocked(id: SubscriptionId, use: Boolean): Outcome<ActivationResult?> {
        val st = when (val s = state()) {
            is Outcome.Failure -> return s
            is Outcome.Success -> s.value
        }
        val sub = st.find(id) ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "нет подписки $id")
        if (sub.useProviderLists == use) return Outcome.Success(null)
        val next = sub.copy(useProviderLists = use)
        val result = if (core.appliedSubscription()?.id == id) {
            when (val r = core.userPolicy.change(core.userPolicy.currentOrDefault(), core.providerListsOf(next))) {
                is Outcome.Failure -> return r
                is Outcome.Success -> r.value.also { if (it is ActivationResult.Rejected) return r }
            }
        } else {
            null
        }
        return commit(st.copy(items = st.items.map { if (it.id == id) next else it })).map { result }
    }

    /**
     * Маршрутизация и DNS поставщика у подписки [id] — привязать или
     * отвязать (D-98). Привязывает пользователь в окне согласия (оно — в
     * оболочке): что заменят и что останется своим. Подписка не применена —
     * привязка записывается и действует, когда её применят. Применена —
     * сразу: включение загружает подписку заново (тело могло не измениться,
     * а прежняя ревизия применена без маршрутизации поставщика), выключение
     * — смена политики. Отказ загрузки или активации — привязка прежняя.
     */
    suspend fun setProviderPolicy(id: SubscriptionId, use: Boolean, fetcher: SubscriptionFetcher, appVersion: String): Outcome<ActivationResult?> {
        val st = when (val s = state()) {
            is Outcome.Failure -> return s
            is Outcome.Success -> s.value
        }
        val sub = st.find(id) ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "нет подписки $id")
        val want = if (use) RoutingBinding.PROVIDER_ROUTING else RoutingBinding.USER_ROUTING
        if (sub.binding == want) return Outcome.Success(null)
        fun bind(b: RoutingBinding) = edit { s -> s.copy(items = s.items.map { if (it.id == id) it.copy(binding = b) else it }) }
        if (core.appliedSubscription()?.id != id) return bind(want).map { null }
        if (use) {
            val run = when (val r = refresh(id, fetcher, appVersion, force = true, binding = want)) {
                is Outcome.Failure -> return r
                is Outcome.Success -> r.value
            }
            (run.update as? UpdateResult.Failed)?.let { f -> return Outcome.Failure(f.diagnostics.filter { it.isError }) }
            return Outcome.Success(run.activation)
        }
        // Сначала привязка: сбой между шагами оставит политику пользователя, а не правила поставщика без привязки.
        bind(want).let { if (it is Outcome.Failure) return it }
        val r = core.userPolicy.change(core.userPolicy.currentOrDefault(), core.providerListsOf(sub), bound = null)
        if (r is Outcome.Failure || (r as? Outcome.Success)?.value is ActivationResult.Rejected) bind(sub.binding)
        return r
    }

    /**
     * Фоновое обновление (D-39): только применённая подписка и только если
     * пора ([UpdateSchedule.due]). null — обновлять нечего.
     */
    suspend fun refreshDue(fetcher: SubscriptionFetcher, appVersion: String): Outcome<SubscriptionRun>? {
        // JobScheduler/desktop callers may overlap. Skip a second automatic
        // request instead of fetching the same due revision in parallel.
        if (!backgroundRefresh.tryLock()) return null
        return try {
            val st = state().valueOrNull() ?: return null
            val activation = core.activation.state
            val active = appliedUrl(st, activation) ?: return null
            if (!UpdateSchedule.due(active, clock.nowMillis())) return null
            refreshSnapshot(st, active.id, fetcher, appVersion, expectedActivation = activation)
        } finally {
            backgroundRefresh.unlock()
        }
    }

    /** Ближайший срок фонового обновления, мс от сейчас; null — автообновления нет. */
    fun nextDueMillis(): Long? {
        val st = state().valueOrNull() ?: return null
        val active = appliedUrl(st, core.activation.state) ?: return null
        return UpdateSchedule.waitMillis(active, clock.nowMillis())
    }

    private fun acceptedRevisionActive(st: SubscriptionsState, sub: Subscription, activation: ActivationState): Boolean {
        val record = activation.active ?: return false
        val accepted = sub.lastSuccessful ?: return false
        return st.activeId == sub.id && activation.activeConfig != null &&
            record.source == "subscription:${sub.id}#${accepted.number}" &&
            record.sourceChecksum == accepted.checksum
    }

    private fun appliedUrl(st: SubscriptionsState, activation: ActivationState): Subscription? {
        val source = activation.active?.source ?: return null
        if (activation.activeConfig == null) return null
        return st.activeId?.let(st::find)?.takeIf {
            it.source is SubscriptionSource.Url && source.substringBefore('#') == "subscription:" + it.id
        }
    }

    companion object {
        const val MAX_URL: Int = 2048
        const val MAX_NAME: Int = 64
        const val MAX_SUBSCRIPTIONS: Int = 64

        /** Что не так с адресом, который не [isSubscriptionUrl], — для отказа и для импорта. */
        const val URL_RULE: String =
            "адрес подписки — https:// с корректным хостом и портом, без userinfo, фрагмента, пробелов и управляющих символов, до $MAX_URL символов"

        /** Без пробелов и управляющих символов: из адреса берётся имя подписки по умолчанию. */
        fun isSubscriptionUrl(text: String): Boolean =
            text.startsWith("https://") && text.length in 9..MAX_URL && SubscriptionHttpsTarget.parse(text) != null

        private fun hostOf(url: String): String =
            url.removePrefix("https://").substringBefore('/').substringBefore('?').substringAfterLast('@').take(MAX_NAME)

        // Одно правило имени для добавления, «своих серверов» и переименования:
        // без краевых пробелов, не длиннее MAX_NAME, без управляющих символов —
        // имя видно в списке, в уведомлении и в журнале.
        private fun cleanName(name: String): String = name.trim().take(MAX_NAME)

        private fun isValidName(name: String): Boolean = com.dpsmpx.dppass.core.DisplayName.safe(name)

        private fun <T> invalidName(): Outcome<T> = Outcome.failure(DiagCode.NAME_INVALID, "имя пустое или с управляющими символами")
    }
}

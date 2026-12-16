package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.SiteList
import com.dpsmpx.dppass.routing.SiteListKind
import com.dpsmpx.dppass.routing.SiteLists

/**
 * Политика в приложении (D-38): чтение (один раз), смена и применение к
 * действующим серверам. Смена — транзакция D-07: политика записывается,
 * только если активация с ней прошла (или активировать нечего).
 */
class PolicyService(private val store: PolicyStore, private val core: DPpassCore) {
    @Volatile
    private var cached: UserPolicy? = null

    fun current(): Outcome<UserPolicy> = cached?.let { Outcome.Success(it) } ?: store.load().also { r ->
        if (r is Outcome.Success) cached = r.value
    }

    /** Политика без отказа хранилища: при нём — по умолчанию (интерфейс показывает причину отдельно). */
    fun currentOrDefault(): UserPolicy = current().valueOrNull() ?: UserPolicy.DEFAULT

    /**
     * Новая политика. Если есть активная конфигурация — её серверы
     * активируются с новой маршрутизацией и DNS; отказ активации — отказ
     * смены, прежняя политика и конфигурация остаются. Действуют
     * маршрутизация и DNS поставщика ([bound], D-98) — меняется только
     * слой своих настроек поверх них, остальное политики ждёт отвязки.
     */
    suspend fun change(
        next: UserPolicy,
        provider: SiteLists = core.activeProviderLists(),
        bound: ProviderPolicyState? = core.providerPolicyInEffect(),
    ): Outcome<ActivationResult?> {
        val problems = PolicyBuilder.validate(next)
        if (problems.any { it.isError }) return Outcome.Failure(problems)
        val active = core.activation.state
        val config = active.activeConfig
        val record = active.active
        val result = if (config != null && record != null && config.profiles.isNotEmpty()) {
            val ir = if (bound != null) ProviderPolicy.relayer(config, next, provider) else PolicyBuilder.apply(config, next, provider)
            val r = core.activation.activate(ir, record.source, record.sourceChecksum)
            core.logActivation(r)
            if (r is ActivationResult.Rejected) return Outcome.Success(r)
            r
        } else {
            null
        }
        return when (val w = store.save(next)) {
            is Outcome.Failure -> w
            is Outcome.Success -> Outcome.Success(result.also { cached = next })
        }
    }

    /**
     * Свои списки из текста правки (D-93): [texts] — новые тексты списков,
     * прочие остаются. Неверная строка, запись в двух списках или код
     * geosite/geoip, которого нет в наборе ядра (D-27), — отказ до смены
     * политики, с номером строки.
     */
    suspend fun setSiteLists(texts: Map<SiteListKind, String>): Outcome<ActivationResult?> {
        var lists = currentOrDefault().lists
        val problems = mutableListOf<Diagnostic>()
        for ((kind, text) in texts) {
            when (val r = SiteList.parse(text, "${PolicyBuilder.LISTS_PATH}.${kind.wire}")) {
                is Outcome.Failure -> problems += r.errors
                is Outcome.Success -> lists = lists.with(kind, r.value)
            }
        }
        if (problems.isNotEmpty()) return Outcome.Failure(problems)
        return changeLists(lists)
    }

    /** Добавить списки импорта (профиль Happ, D-93) к своим: та же запись из другого своего списка переезжает. */
    suspend fun addSiteLists(add: SiteLists): Outcome<ActivationResult?> = changeLists(currentOrDefault().lists.merge(add))

    private suspend fun changeLists(lists: SiteLists): Outcome<ActivationResult?> {
        val problems = lists.validate(PolicyBuilder.LISTS_PATH) + core.checkSiteLists(lists)
        if (problems.any { it.isError }) return Outcome.Failure(problems.filter { it.isError })
        return change(currentOrDefault().copy(lists = lists))
    }

    /** Свои списки включить или выключить (D-94): списки хранятся, меняется только, действуют ли они. */
    suspend fun setListsEnabled(enabled: Boolean): Outcome<ActivationResult?> = change(currentOrDefault().copy(listsEnabled = enabled))

    /**
     * Основа для подписки: своя маршрутизация из документа, если она
     * действует, иначе — политика со списками поставщика [provider] (D-94).
     */
    fun baseFor(state: ActivationState, provider: SiteLists = core.activeProviderLists(), policy: UserPolicy? = null): ConfigIr {
        val config = state.activeConfig
        return if (config != null && state.active?.source == OWN_DOCUMENT) config else PolicyBuilder.ir(policy ?: currentOrDefault(), provider)
    }

    companion object {
        /** Источник записи активации у своего документа (`DPpassCore.importAndActivate`). */
        const val OWN_DOCUMENT: String = "user-import"
    }
}

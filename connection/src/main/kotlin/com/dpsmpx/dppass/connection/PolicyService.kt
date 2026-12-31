package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.withDiagnostics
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

    @Synchronized
    fun current(): Outcome<UserPolicy> = cached?.let { Outcome.Success(it) } ?: store.load().also { r ->
        if (r is Outcome.Success) cached = r.value
    }

    /** Политика без отказа хранилища: при нём — по умолчанию (интерфейс показывает причину отдельно). */
    fun currentOrDefault(): UserPolicy = current().valueOrNull() ?: UserPolicy.DEFAULT

    /**
     * D-214. Слои поставщика вычисляются после восстановления активации,
     * пока согласие и привязка не могут измениться. При D-98 свои настройки
     * применяются поверх действующей политики поставщика до отвязки.
     */
    suspend fun change(next: UserPolicy): Outcome<ActivationResult?> = edit { Outcome.Success(next) }

    suspend fun change(
        next: UserPolicy,
        provider: SiteLists = core.activeProviderLists(),
        bound: ProviderPolicyState? = core.providerPolicyInEffect(),
    ): Outcome<ActivationResult?> = edit({ config, policy -> layer(config, policy, provider, bound) }) { Outcome.Success(next) }

    private fun layer(config: ConfigIr, next: UserPolicy, provider: SiteLists, bound: ProviderPolicyState?): ConfigIr =
        if (bound != null) ProviderPolicy.relayer(config, next, provider) else PolicyBuilder.apply(config, next, provider)

    private suspend fun edit(
        build: (ConfigIr, UserPolicy) -> ConfigIr = { config, policy ->
            layer(config, policy, core.activeProviderLists(), core.providerPolicyInEffect())
        },
        update: (UserPolicy) -> Outcome<UserPolicy>,
    ): Outcome<ActivationResult?> = core.subscriptions.withStableBook {
        val restored = core.activation.restoreAwaitingActivation()
        if (restored.any { it.isError }) return@withStableBook Outcome.Failure(restored)
        // Вычисляем правки списков под тем же замком. Отказ чтения не даёт
        // права начинать с настроек по умолчанию и затирать остальные поля.
        val current = when (val read = current()) {
            is Outcome.Failure -> return@withStableBook read
            is Outcome.Success -> read
        }
        val next = when (val changed = update(current.value)) {
            is Outcome.Failure -> return@withStableBook changed
            is Outcome.Success -> changed.value
        }
        val problems = PolicyBuilder.validate(next)
        if (problems.any { it.isError }) return@withStableBook Outcome.Failure(problems)
        val result = core.activation.changePolicy(next, store) { config ->
            if (core.activation.state.active?.source?.startsWith("subscription:") == true) {
                val read = core.subscriptions.state()
                if (read is Outcome.Failure) return@changePolicy read
            }
            Outcome.Success(build(config, next))
        }
        val activation = result.valueOrNull()
        synchronized(this) {
            when {
                result is Outcome.Failure -> cached = null
                activation !is ActivationResult.Rejected -> cached = next
            }
        }
        if (activation != null) core.logActivation(activation)
        result.withDiagnostics(restored + current.diagnostics)
    }

    /**
     * Свои списки из текста правки (D-93): [texts] — новые тексты списков,
     * прочие остаются. Неверная строка, запись в двух списках или код
     * geosite/geoip, которого нет в наборе ядра (D-27), — отказ до смены
     * политики, с номером строки.
     */
    suspend fun setSiteLists(texts: Map<SiteListKind, String>): Outcome<ActivationResult?> = edit { policy ->
        var lists = policy.lists
        val problems = mutableListOf<Diagnostic>()
        for ((kind, text) in texts) {
            when (val r = SiteList.parse(text, "${PolicyBuilder.LISTS_PATH}.${kind.wire}")) {
                is Outcome.Failure -> problems += r.errors
                is Outcome.Success -> lists = lists.with(kind, r.value)
            }
        }
        if (problems.isNotEmpty()) return@edit Outcome.Failure(problems)
        changeLists(policy, lists)
    }

    /** Добавить списки импорта (профиль Happ, D-93) к своим: та же запись из другого своего списка переезжает. */
    suspend fun addSiteLists(add: SiteLists): Outcome<ActivationResult?> = edit { changeLists(it, it.lists.merge(add)) }

    private fun changeLists(policy: UserPolicy, lists: SiteLists): Outcome<UserPolicy> {
        val problems = lists.validate(PolicyBuilder.LISTS_PATH) + core.checkSiteLists(lists)
        if (problems.any { it.isError }) return Outcome.Failure(problems.filter { it.isError })
        return Outcome.Success(policy.copy(lists = lists))
    }

    /** Свои списки включить или выключить (D-94): списки хранятся, меняется только, действуют ли они. */
    suspend fun setListsEnabled(enabled: Boolean): Outcome<ActivationResult?> = edit { Outcome.Success(it.copy(listsEnabled = enabled)) }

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

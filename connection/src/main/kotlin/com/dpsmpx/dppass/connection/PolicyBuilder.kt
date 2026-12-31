package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.core.RuleId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.routing.AppPolicy
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsRule
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.routing.Layers
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.RoutingPolicy
import com.dpsmpx.dppass.routing.RoutingValidator
import com.dpsmpx.dppass.routing.Rule
import com.dpsmpx.dppass.routing.SiteListKind
import com.dpsmpx.dppass.routing.SiteLists

/**
 * Политика → маршрутизация и DNS (D-38). Детерминирована; правила —
 * с постоянными id, чтобы объяснение решений называло их одинаково.
 */
object PolicyBuilder {
    const val DNS_REMOTE: String = "remote"
    const val DNS_LOCAL: String = "local"
    const val RULE_ADS: String = "policy-ads"
    const val RULE_RU_SITES: String = "policy-ru-sites"
    const val RULE_RU_IP: String = "policy-ru-ip"

    /** Списки набора геоданных (D-27): есть в dlc и DB-IP; компилятор сверяет их с набором. */
    const val GEOSITE_ADS: String = "category-ads-all"
    const val GEOSITE_RU: String = "category-ru"
    const val GEOIP_RU: String = "ru"

    /** Проверка политики: только выбранные — хотя бы одно приложение (иначе VpnService пустил бы в туннель все). */
    fun validate(p: UserPolicy): List<Diagnostic> {
        val out = mutableListOf<Diagnostic>()
        if (p.appMode == AppMode.ONLY && p.apps.isEmpty()) {
            out += Diagnostic.error(
                DiagCode.APP_POLICY_CONFLICT,
                "«только выбранные приложения» без единого приложения: туннель не для кого",
                "policy.apps",
            )
        }
        if (p.apps.size > UserPolicy.MAX_APPS) {
            out += Diagnostic.error(DiagCode.LIMIT_EXCEEDED, "приложений в политике больше ${UserPolicy.MAX_APPS}", "policy.apps")
        }
        for (pkg in p.apps.filterNot(RoutingValidator::isValidPackage)) {
            out += Diagnostic.error(DiagCode.PACKAGE_INVALID, "не имя пакета Android: ${pkg.take(64)}", "policy.apps")
        }
        out += p.lists.validate(LISTS_PATH)
        return out
    }

    /** Путь находок своих списков: настройка, а не поле документа (D-05). */
    const val LISTS_PATH: String = "policy.lists"

    /** Постоянный id правила своего списка: по имени (`…-sites`) или по адресу (`…-ip`). */
    fun ownRule(kind: SiteListKind, names: Boolean): String = "${Layers.OWN}${kind.wire}-${if (names) "sites" else "ip"}"

    /** Правила своих списков (D-93): блокировать, через туннель, напрямую; по имени и по адресу — отдельно (у правила это И). */
    fun ownRules(lists: SiteLists): List<Rule> = listRules(lists, ::ownRule)

    /** Постоянный id правила списка поставщика (D-94): как у своего, с другим началом. */
    fun providerRule(kind: SiteListKind, names: Boolean): String = "${Layers.PROVIDER_LISTS}${kind.wire}-${if (names) "sites" else "ip"}"

    /** Правила списков поставщика (D-94) — в том же порядке, что свои. */
    fun providerRules(lists: SiteLists): List<Rule> = listRules(lists, ::providerRule)

    private fun listRules(lists: SiteLists, id: (SiteListKind, Boolean) -> String): List<Rule> = SiteLists.ORDER.flatMap { kind ->
        val list = lists[kind]
        listOfNotNull(
            list.names()?.let { Rule(RuleId(id(kind, true)), it, kind.action) },
            list.addresses()?.let { Rule(RuleId(id(kind, false)), it, kind.action) },
        )
    }

    /** Свои списки, если они включены (D-94). */
    fun own(p: UserPolicy): SiteLists = if (p.listsEnabled) p.lists else SiteLists.NONE

    /** Выбор приложений (D-38; свой выбор без сервера — D-73) → уровень VpnService. */
    fun apps(mode: AppMode, packages: Set<String>): AppPolicy = when (mode) {
        AppMode.ALL -> AppPolicy.AllApps
        AppMode.EXCEPT -> if (packages.isEmpty()) AppPolicy.AllApps else AppPolicy.ExceptApps(packages)
        AppMode.ONLY -> AppPolicy.OnlyApps(packages)
    }

    /** Отечественное идёт напрямую: явными правилами (RU_DIRECT) или автосплитом (AUTO). */
    private fun domesticDirect(p: UserPolicy): Boolean = p.mode == RoutingMode.RU_DIRECT || p.mode == RoutingMode.AUTO

    /**
     * [provider] — списки поставщика применённой подписки, если пользователь
     * их включил (D-94): после своих — свои настройки поверх поставщика, —
     * но раньше рекламы и режима.
     */
    fun routing(p: UserPolicy, provider: SiteLists = SiteLists.NONE): RoutingPolicy {
        // Свои списки (D-93) — первыми: выбор пользователя сильнее режима и поставщика (D-94).
        val rules = ownRules(own(p)).toMutableList()
        rules += providerRules(provider)
        // Реклама — следом: и на российских сайтах тоже.
        if (p.blockAds) rules += Rule(RuleId(RULE_ADS), Conditions(geoSites = listOf(GEOSITE_ADS)), RouteAction.BLOCK)
        if (p.mode == RoutingMode.RU_DIRECT) {
            // Явные правила: отечественное напрямую до любых запасных.
            rules += Rule(RuleId(RULE_RU_SITES), Conditions(geoSites = listOf(GEOSITE_RU)), RouteAction.DIRECT)
            rules += Rule(RuleId(RULE_RU_IP), Conditions(geoIps = listOf(GEOIP_RU)), RouteAction.DIRECT)
        }
        // AUTO (D-45): отечественное уводит напрямую запасное правило автосплита,
        // само, без выбора сайтов и приложений.
        return RoutingPolicy(
            rules = rules,
            defaultAction = RouteAction.PROXY,
            apps = apps(p.appMode, p.apps),
            bypassLan = p.bypassLan,
            automaticDomestic = p.mode == RoutingMode.AUTO,
        )
    }

    /**
     * DNS: всё — DoH выбранного резолвера через туннель. В режимах
     * [RoutingMode.RU_DIRECT] и [RoutingMode.AUTO] российские имена —
     * системному резолверу мимо туннеля: соединение с ними и так идёт мимо
     * туннеля, а ответ зарубежного резолвера указывал бы на зарубежные узлы CDN.
     */
    fun dns(p: UserPolicy, provider: SiteLists = SiteLists.NONE): DnsPolicy {
        val remote = DnsServer(DNS_REMOTE, DnsTransport.Https(p.dns.url), DnsRoute.TUNNEL)
        // Свои списки (D-93): имена «напрямую» — системному резолверу (соединение и так мимо
        // туннеля); имена «через туннель» — резолверу через туннель, даже если они российские.
        // Списки поставщика (D-94) — так же, после своих: первое правило решает.
        val layers = listOf(own(p), provider).map { it.proxy.names() to it.direct.names() }
        val local = domesticDirect(p) || layers.any { it.second != null }
        if (!local) return DnsPolicy(servers = listOf(remote), defaultServerId = DNS_REMOTE)
        val rules = layers.flatMap { (proxy, direct) ->
            listOfNotNull(
                proxy?.let { DnsRule(it.domains, it.geoSites, DNS_REMOTE) },
                direct?.let { DnsRule(it.domains, it.geoSites, DNS_LOCAL) },
            )
        } + listOfNotNull(if (domesticDirect(p)) DnsRule(emptyList(), listOf(GEOSITE_RU), DNS_LOCAL) else null)
        return DnsPolicy(
            servers = listOf(remote, DnsServer(DNS_LOCAL, DnsTransport.System, DnsRoute.DIRECT)),
            defaultServerId = DNS_REMOTE,
            rules = rules,
        )
    }

    /** Те же серверы — с маршрутизацией и DNS политики и списками поставщика [provider] (D-94). */
    fun apply(base: ConfigIr, p: UserPolicy, provider: SiteLists = SiteLists.NONE): ConfigIr =
        base.copy(routing = routing(p, provider), dns = dns(p, provider))

    /** Конфигурация без серверов — основа для подписки. */
    fun ir(p: UserPolicy, provider: SiteLists = SiteLists.NONE): ConfigIr =
        ConfigIr(name = null, profiles = emptyList(), routing = routing(p, provider), dns = dns(p, provider))
}

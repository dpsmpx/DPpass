package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.engine.ShareSpec
import com.dpsmpx.dppass.routing.AppLowering
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsStrategy
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.DomainResolution
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.RouteEvaluator
import com.dpsmpx.dppass.routing.SplitSites
import com.dpsmpx.dppass.routing.TransportProtocol

/** Правила маршрутизации и DNS одной компиляции. Ошибки идут в общий список. */
internal class XrayRouting(
    private val geodata: GeodataCodes,
    private val dnsHijackAnyAddress: Boolean,
    private val reject: (DiagCode, String, String) -> Unit,
) {
    /** Коды geoip/geosite условия — против набора геоданных ядра (D-27). */
    fun checkGeo(geoSites: List<String>, geoIps: List<String>, path: String) {
        when (val g = geodata) {
            GeodataCodes.Unchecked -> Unit
            is GeodataCodes.Missing -> for ((field, codes) in listOf("geosite" to geoSites, "geoip" to geoIps)) {
                if (codes.isEmpty()) continue
                reject(DiagCode.GEODATA_UNAVAILABLE, "набора геоданных нет (${g.reason}) — условие $field не выполнить", "$path.$field")
            }
            is GeodataCodes.Installed -> {
                val m = g.manifest
                for (code in geoIps.filter { it !in m.geoIp }) {
                    reject(DiagCode.GEO_CODE_UNKNOWN, "geoip:$code — такого кода нет в наборе геоданных (${m.summary})", "$path.geoip")
                }
                for (entry in geoSites) {
                    val code = entry.substringBefore('@')
                    val attrs = entry.split('@').drop(1)
                    val known = m.siteAttributes(code)
                    if (known == null) {
                        reject(DiagCode.GEO_CODE_UNKNOWN, "geosite:$code — такого списка нет в наборе геоданных (${m.summary})", "$path.geosite")
                        continue
                    }
                    // Xray берёт правила списка, у которых есть каждый из атрибутов сразу
                    // (common/geodata, siteDecoder): атрибута нет в списке или нет правила
                    // со всеми ними — условие молча пустое (D-05).
                    val absent = attrs.filter { it !in known }
                    for (a in absent) {
                        reject(DiagCode.GEO_CODE_UNKNOWN, "geosite:$entry — у списка $code нет атрибута @$a (${m.summary})", "$path.geosite")
                    }
                    if (absent.isEmpty() && !m.siteHasRuleWithAll(code, attrs)) {
                        reject(
                            DiagCode.GEO_CODE_UNKNOWN,
                            "geosite:$entry — в списке $code нет правила со всеми атрибутами ${attrs.distinct().joinToString("") { "@$it" }} " +
                                "сразу: ядро берёт только такие, и условие не сработало бы ни разу (${m.summary})",
                            "$path.geosite",
                        )
                    }
                }
            }
        }
    }

    // ---- маршрутизация ----

    fun routing(
        ir: ConfigIr,
        withTun: Boolean,
        share: ShareSpec? = null,
        splitSites: SplitSites = SplitSites.NONE,
        splitTag: String = XrayBackend.TAG_DIRECT_SPLIT,
        splitQuicTag: String = XrayBackend.TAG_BLOCK,
        forceQuicTcp: Boolean = false,
        catchAllHttps: Boolean = false,
        catchAllQuic: Boolean = false,
        blockAdult: Boolean,
    ): JsonObject {
        val lowered = AppLowering.lower(ir.routing)
        val rules = mutableListOf<JsonValue>()
        if (share != null) {
            // Раздача (D-51) — только другим устройствам: на входы раздачи пускаются
            // лишь клиенты из подсетей раздачи. Адрес самого телефона и всё вне
            // этих подсетей — приложение телефона (оно может привязать сокет к
            // любому своему адресу); ему отказ, иначе оно обошло бы через прокси
            // политику приложений (D-38).
            rules += Json.obj(
                "ruleTag" to Json.str("${XrayBackend.SYSTEM_PREFIX}share-guard"),
                "inboundTag" to Json.strings(shareTags(share)),
                "source" to Json.strings(shareRefused(share).map { it.toString() }),
                "outboundTag" to Json.str(XrayBackend.TAG_BLOCK),
            )
        }
        if (withTun) {
            // Приложения в туннеле спрашивают DNS у адреса TUN (на Linux — у любого
            // адреса, см. KDoc класса); ответ — по DnsPolicy.
            rules += Json.obj(
                "ruleTag" to Json.str("${XrayBackend.SYSTEM_PREFIX}dns-hijack"),
                "inboundTag" to Json.strings(listOf(XrayBackend.TAG_TUN_IN)),
                "ip" to Json.strings(listOf(XrayBackend.TUN_DNS4)).takeUnless { dnsHijackAnyAddress },
                "port" to Json.str("53"),
                "outboundTag" to Json.str(XrayBackend.TAG_DNS_OUT),
            )
        }
        // Запросы DNS-серверов, которые идут через диспетчер ядра, — до правил
        // пользователя: иначе правило direct увело бы имена мимо туннеля (T4).
        for (s in ir.dns.servers.distinctBy { it.id }) {
            if (!viaDispatcher(s)) continue
            rules += Json.obj(
                "ruleTag" to Json.str("${XrayBackend.SYSTEM_PREFIX}dns:${s.id}"),
                "inboundTag" to Json.strings(listOf(XrayBackend.dnsTag(s.id))),
                "outboundTag" to Json.str(if (s.route == DnsRoute.TUNNEL) XrayBackend.TAG_PROXY else XrayBackend.TAG_DIRECT),
            )
        }
        // D-202. Служебные маршруты выше. Списки разбиения, подписка
        // и правила документа не должны отменять локальную блокировку.
        if (blockAdult) {
            val category = RouteEvaluator.SITE_ADULT
            checkGeo(listOf(category), emptyList(), "settings.block_adult")
            rules += Json.obj(
                "ruleTag" to Json.str("${XrayBackend.SYSTEM_PREFIX}adult"),
                "domain" to Json.strings(listOf("geosite:$category")),
                "outboundTag" to Json.str(XrayBackend.TAG_BLOCK),
            )
        }
        // Только локальный Zapret2 VPN: при сбоях QUIC принудить HTTP/2 по TCP.
        // Срабатывает до domain/QUIC-sniffing: имена CDN и IP могут быть неизвестны.
        // DNS (53) и весь прочий UDP пропускаем, обычные подписки не затронуты.
        if (forceQuicTcp && withTun) {
            rules += Json.obj(
                "ruleTag" to Json.str("${XrayBackend.SYSTEM_PREFIX}zapret2-quic-tcp"),
                "inboundTag" to Json.strings(listOf(XrayBackend.TAG_TUN_IN)),
                "port" to Json.str("443"),
                "network" to Json.str("udp"),
                "outboundTag" to Json.str(XrayBackend.TAG_BLOCK),
            )
        }
        rules += splitSiteRules(splitSites, withTun, splitTag, splitQuicTag)
        // Unknown IP/SNI and ECH routes cannot reliably match the domain
        // allowlist. Opt-in Android Zapret2 fallback: send all TCP/443
        // through the same local desync dialer (never a remote proxy).
        // DNS and all other ports remain governed by their usual rules.
        if (catchAllHttps && withTun) {
            rules += Json.obj(
                "ruleTag" to Json.str("${XrayBackend.SYSTEM_PREFIX}zapret2-https-unmatched"),
                "inboundTag" to Json.strings(listOf(XrayBackend.TAG_TUN_IN)),
                "port" to Json.str("443"),
                "network" to Json.str("tcp"),
                "outboundTag" to Json.str(XrayBackend.TAG_PROXY),
            )
        }
        // QUIC Initial may not expose a domain to the sniffer. With
        // the opt-in IP/ECH fallback, try the same local fake UDP
        // dialer for unidentified UDP/443 as well. The dialer injects
        // decoys only for recognized QUIC Initial; other UDP is intact.
        if (catchAllQuic && withTun) {
            rules += Json.obj(
                "ruleTag" to Json.str("${XrayBackend.SYSTEM_PREFIX}zapret2-quic-unmatched"),
                "inboundTag" to Json.strings(listOf(XrayBackend.TAG_TUN_IN)),
                "port" to Json.str("443"),
                "network" to Json.str("udp"),
                "outboundTag" to Json.str(XrayBackend.TAG_PROXY),
            )
        }
        val user = mutableListOf<JsonObject>()
        for ((i, rule) in lowered.engineRules.withIndex()) {
            val at = "$.routing.rules[${ir.routing.rules.indexOf(rule).takeIf { it >= 0 } ?: i}]"
            user += userRule(rule.id.value, rule.conditions, XrayBackend.outboundTag(rule.action), at)
        }
        // Автоматический раздельный маршрут (D-45): отечественное — напрямую,
        // ПОСЛЕ явных правил пользователя. geosite и geoip — отдельными
        // правилами: в одном правиле Xray соединяет их через И (D-31), а
        // смысл D-45 — ИЛИ (имя ИЛИ адрес отечественные). Коды сверяются с
        // набором (D-27).
        if (ir.routing.automaticDomestic) {
            val site = RouteEvaluator.SITE_RU
            val ip = RouteEvaluator.IP_RU
            checkGeo(listOf(site), emptyList(), "$.routing.automatic_domestic")
            checkGeo(emptyList(), listOf(ip), "$.routing.automatic_domestic")
            user += userRule(
                "${XrayBackend.SYSTEM_PREFIX}auto-domestic-site",
                Conditions(geoSites = listOf(site)),
                XrayBackend.TAG_DIRECT,
                "$.routing.automatic_domestic",
            )
            user += userRule(
                "${XrayBackend.SYSTEM_PREFIX}auto-domestic-ip",
                Conditions(geoIps = listOf(ip)),
                XrayBackend.TAG_DIRECT,
                "$.routing.automatic_domestic",
            )
        }
        // Раздача (D-51, T11): «напрямую» для её клиентов — через свой исходящий,
        // закрытый для loopback телефона. Правила те же, что у телефона: перед
        // каждым правилом direct — его копия только для входов раздачи (ruleTag у
        // Xray не повторяется: `dppass:share:<id>`, в id пользователя двоеточий нет);
        // действие по умолчанию direct — последним правилом для них же. Без
        // раздачи конфигурация не меняется.
        for (r in user) {
            if (share != null && (r["outboundTag"] as? JsonString)?.value == XrayBackend.TAG_DIRECT) {
                rules += JsonObject(
                    r.fields + mapOf(
                        "ruleTag" to JsonString("${XrayBackend.SYSTEM_PREFIX}share:${(r["ruleTag"] as JsonString).value}"),
                        "inboundTag" to Json.strings(shareTags(share)),
                        "outboundTag" to JsonString(XrayBackend.TAG_DIRECT_SHARE),
                    ),
                )
            }
            rules += r
        }
        if (share != null && ir.routing.defaultAction == RouteAction.DIRECT) {
            rules += Json.obj(
                "ruleTag" to Json.str("${XrayBackend.SYSTEM_PREFIX}share-default"),
                "inboundTag" to Json.strings(shareTags(share)),
                "outboundTag" to Json.str(XrayBackend.TAG_DIRECT_SHARE),
            )
        }
        return Json.obj(
            "domainStrategy" to Json.str(domainStrategy(ir.routing.domainResolution, withTun)),
            "rules" to Json.arr(rules),
        )
    }

    /**
     * Список «Напрямую с разбиением» (D-72) — после служебных правил (DNS
     * — T4) и раньше правил документа: это выбор пользователя на телефоне,
     * и он сильнее документа. UDP 443 — закрыт: в QUIC Initial имя идёт
     * целиком, а `fragment` режет только TLS поверх TCP; приложения
     * переходят на TCP. Только вход TUN: клиенты раздачи — без разбиения,
     * как в D-68. Имя ядро знает из распознавания у входа TUN (`sniffing`).
     * TCP — на [splitTag]: с сервером — `dppass:direct-split`, без сервера —
     * `proxy` (D-73).
     */
    fun splitSiteRules(
        sites: SplitSites, withTun: Boolean,
        splitTag: String = XrayBackend.TAG_DIRECT_SPLIT,
        splitQuicTag: String = XrayBackend.TAG_BLOCK,
    ): List<JsonObject> {
        if (sites.isEmpty) return emptyList()
        checkGeo(sites.geoSites, emptyList(), SplitSites.PATH)
        val names = sites.domains.map { "domain:$it" } + sites.geoSites.map { "geosite:$it" }
        val inbound = if (withTun) Json.strings(listOf(XrayBackend.TAG_TUN_IN)) else null
        return listOf(
            Json.obj(
                "ruleTag" to Json.str(XrayBackend.RULE_SPLIT_QUIC),
                "inboundTag" to inbound,
                "domain" to Json.strings(names),
                "port" to Json.str("443"),
                "network" to Json.str("udp"),
                "outboundTag" to Json.str(splitQuicTag),
            ),
            Json.obj(
                "ruleTag" to Json.str(XrayBackend.RULE_SPLIT_SITES),
                "inboundTag" to inbound,
                "domain" to Json.strings(names),
                "network" to Json.str("tcp"),
                "outboundTag" to Json.str(splitTag),
            ),
        )
    }

    /**
     * `if_no_domain_match`: повтор по IP, только когда у соединения нет
     * адреса (`RouteEvaluator`). Из TUN адрес есть всегда, и смысл IR —
     * один проход (`AsIs`). `IPIfNonMatch` Xray повторяет проход и при
     * известном адресе, подменяя его адресами из своего DNS
     * (`app/router/router.go`, `features/routing/dns/context.go`), —
     * это изменило бы смысл молча.
     */
    private fun domainStrategy(r: DomainResolution, withTun: Boolean): String = when {
        r == DomainResolution.NEVER || withTun -> "AsIs"
        else -> "IPIfNonMatch"
    }

    private fun userRule(id: String, c: Conditions, outbound: String, path: String): JsonObject {
        if (c.apps.isNotEmpty()) {
            reject(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "правило с приложениями в ядре", "$path.apps")
        }
        if (c.networks.isNotEmpty()) {
            reject(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "условие network", "$path.network")
        }
        checkGeo(c.geoSites, c.geoIps, path)
        val names = c.domains.map(::domainRule) + c.geoSites.map { "geosite:$it" }
        val ips = c.ipCidrs.map { it.toString() } + c.geoIps.map { "geoip:$it" }
        val network = when (c.protocols) {
            emptySet<TransportProtocol>() -> null
            setOf(TransportProtocol.TCP) -> "tcp"
            setOf(TransportProtocol.UDP) -> "udp"
            else -> "tcp,udp"
        }
        return Json.obj(
            "ruleTag" to Json.str(id),
            "domain" to names.takeIf { it.isNotEmpty() }?.let(Json::strings),
            "ip" to ips.takeIf { it.isNotEmpty() }?.let(Json::strings),
            "port" to c.ports.takeIf { it.isNotEmpty() }?.let { ports -> Json.str(ports.joinToString(",")) },
            "network" to Json.str(network),
            "outboundTag" to Json.str(outbound),
        )
    }

    // ---- DNS ----

    /**
     * Правила DNS IR — «первое сработавшее правило решает, других
     * серверов имя не видит». В Xray так: на каждое правило — своя
     * запись сервера с его именами, `finalQuery` (дальше не спрашивать)
     * и `skipFallback` (не быть запасным для чужих имён), в порядке
     * правил; сервер по умолчанию — единственный запасной
     * (`app/dns/dns.go`, `sortClients`). Отказ сервера не уводит имя к
     * другому серверу — в том числе мимо туннеля.
     */
    fun dns(policy: DnsPolicy): JsonObject {
        val servers = mutableListOf<JsonValue>()
        for ((i, rule) in policy.rules.withIndex()) {
            checkGeo(rule.geoSites, emptyList(), "$.dns.rules[$i]")
            val s = policy.server(rule.serverId) ?: continue
            val names = rule.domains.map(::domainRule) + rule.geoSites.map { "geosite:$it" }
            val base = dnsServer(s, "$.dns.servers[${policy.servers.indexOf(s)}]") ?: continue
            servers += JsonObject(
                base.fields + mapOf(
                    "domains" to Json.strings(names),
                    "skipFallback" to Json.bool(true),
                    "finalQuery" to Json.bool(true),
                ),
            )
        }
        val default = policy.server(policy.defaultServerId)
        if (default != null) {
            dnsServer(default, "$.dns.servers[${policy.servers.indexOf(default)}]")?.let {
                servers += JsonObject(it.fields + mapOf("finalQuery" to Json.bool(true)))
            }
        }
        return Json.obj(
            "tag" to Json.str(XrayBackend.TAG_DNS_DEFAULT),
            "servers" to Json.arr(servers),
            "queryStrategy" to Json.str(queryStrategy(policy.strategy)),
            "disableFallbackIfMatch" to Json.bool(true),
        )
    }

    /** Сервер в форме Xray: адрес, порт, тег (по нему — маршрут запросов). */
    private fun dnsServer(s: DnsServer, path: String): JsonObject? {
        val tunnel = s.route == DnsRoute.TUNNEL
        val (address, port) = when (val t = s.transport) {
            // Классический UDP Xray всегда шлёт через диспетчер; напрямую — правилом на direct,
            // а адрес по имени пришлось бы резолвить тем же DNS — только IP.
            is DnsTransport.Udp -> {
                if (!tunnel && t.server.host !is Host.Ip) {
                    reject(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "DNS-сервер UDP напрямую — только по IP-адресу", path)
                    return null
                }
                t.server.host.toString() to t.server.port
            }
            is DnsTransport.Tcp -> "${if (tunnel) "tcp" else "tcp+local"}://${t.server}" to null
            is DnsTransport.Https -> (if (tunnel) t.url else "https+local://" + t.url.removePrefix("https://")) to null
            is DnsTransport.Tls -> {
                reject(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "DNS-over-TLS в Xray нет", path)
                return null
            }
            DnsTransport.System -> "localhost" to null
        }
        return Json.obj(
            "address" to Json.str(address),
            "port" to port?.let(Json::num),
            "tag" to Json.str(XrayBackend.dnsTag(s.id)),
        )
    }

    /**
     * Стратегия адресов: приложения сами спрашивают A и AAAA, поэтому
     * `prefer_*` отвечает на оба (`UseIP`), а предпочтение действует там,
     * где адрес выбирает ядро (исходящий `direct`, `directOutbound`).
     */
    private fun queryStrategy(s: DnsStrategy): String = when (s) {
        DnsStrategy.DUAL, DnsStrategy.PREFER_IPV4, DnsStrategy.PREFER_IPV6 -> "UseIP"
        DnsStrategy.IPV4_ONLY -> "UseIPv4"
        DnsStrategy.IPV6_ONLY -> "UseIPv6"
    }

    private fun domainRule(m: DomainMatcher): String = when (m) {
        is DomainMatcher.Full -> "full:${m.name}"
        is DomainMatcher.Suffix -> "domain:${m.suffix}"
        is DomainMatcher.Keyword -> "keyword:${m.keyword}"
    }

    /** Классический UDP и «удалённые» TCP и DoH Xray шлёт через диспетчер; `+local` и система — мимо него. */
    private fun viaDispatcher(s: DnsServer): Boolean = when (s.transport) {
        is DnsTransport.Udp -> true
        is DnsTransport.Tcp, is DnsTransport.Https -> s.route == DnsRoute.TUNNEL
        is DnsTransport.Tls, DnsTransport.System -> false
    }

    private fun shareTags(share: ShareSpec): List<String> = share.endpoints.indices.map { XrayBackend.SHARE_TAG_PREFIX + it }

    /**
     * Источники, которым вход раздачи закрыт (D-51): адреса самого телефона
     * на интерфейсах раздачи, весь IPv4 вне подсетей раздачи и весь IPv6
     * (входы слушают только IPv4). Правила Xray не умеют «кроме», поэтому
     * «всё, кроме подсетей» — дополнение набором подсетей.
     */
    private fun shareRefused(share: ShareSpec): List<Cidr> =
        share.endpoints.map { Cidr.of(it.address, it.address.bitLength) } +
            Cidr.complement(Cidr.ALL_V4, share.endpoints.map { it.subnet }) +
            Cidr.ALL_V6
}

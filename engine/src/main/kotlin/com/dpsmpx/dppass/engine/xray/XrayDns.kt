package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsStrategy
import com.dpsmpx.dppass.routing.DnsTransport

/** D-207. Передача проверенной политики DNS в Xray с сохранением транспорта и маршрута. */
internal class XrayDns(
    private val routes: XrayRouting,
    private val reject: (DiagCode, String, String) -> Unit,
) {
    /**
     * Правила DNS IR — «первое сработавшее правило решает, других
     * серверов имя не видит». В Xray так: на каждое правило — своя
     * запись сервера с его именами, `finalQuery` (дальше не спрашивать)
     * и `skipFallback` (не быть запасным для чужих имён), в порядке
     * правил; сервер по умолчанию — единственный запасной
     * (`app/dns/dns.go`, `sortClients`). Отказ сервера не уводит имя к
     * другому серверу — в том числе мимо туннеля.
     */
    fun compile(policy: DnsPolicy): JsonObject {
        // Один и тот же сервер может обслуживать несколько правил и быть запасным.
        // Индекс сохраняет путь исходной записи, порядок задают только правила.
        val referenced = policy.rules.mapTo(mutableSetOf(policy.defaultServerId)) { it.serverId }
        val byId = mutableMapOf<String, JsonObject>()
        for ((i, server) in policy.servers.withIndex()) {
            if (server.id !in referenced) continue
            val base = dnsServer(server, "$.dns.servers[$i]") ?: continue
            byId[server.id] = base
        }
        val servers = mutableListOf<JsonValue>()
        for ((i, rule) in policy.rules.withIndex()) {
            routes.checkGeo(rule.geoSites, emptyList(), "$.dns.rules[$i]")
            val base = byId[rule.serverId] ?: continue
            val names = rule.domains.map(routes::domainRule) + rule.geoSites.map { "geosite:$it" }
            servers += JsonObject(
                base.fields + mapOf(
                    "domains" to Json.strings(names),
                    "skipFallback" to Json.bool(true),
                    "finalQuery" to Json.bool(true),
                ),
            )
        }
        byId[policy.defaultServerId]?.let {
            servers += JsonObject(it.fields + mapOf("finalQuery" to Json.bool(true)))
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
                // Xray распознаёт эти значения до выбора UDP и игнорирует его маршрут.
                val host = t.server.host
                if (host is Host.Domain && (host.name == "localhost" || host.name == "fakedns")) {
                    reject(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "служебное имя Xray вместо UDP-сервера DNS", "$path.address")
                    return null
                }
                host.toString() to t.server.port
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
}

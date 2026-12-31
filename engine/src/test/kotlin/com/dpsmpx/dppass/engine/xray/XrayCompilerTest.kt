package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.HostAddress
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.DesyncTrick
import com.dpsmpx.dppass.engine.LocalProxySpec
import com.dpsmpx.dppass.engine.ServerlessPlan
import com.dpsmpx.dppass.engine.ShareSpec
import com.dpsmpx.dppass.engine.SystemTun
import com.dpsmpx.dppass.engine.Zapret2ProbeCatalog
import com.dpsmpx.dppass.engine.capabilityDiff
import com.dpsmpx.dppass.engine.mock.MockBackend
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.SplitSites
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

private const val UUID = "00000000-0000-4000-8000-000000000001"

private const val REALITY = """{"id": "r", "name": "R", "server": "203.0.113.10", "port": 443,
  "protocol": {"type": "vless", "id": "$UUID", "flow": "vision"},
  "transport": {"type": "tcp"},
  "security": {"type": "reality", "server_name": "www.example.com",
    "public_key": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "short_id": "01234567"}}"""

private const val DOH = """{"servers": [{"id": "remote", "type": "https", "url": "https://dns.example.net/dns-query", "route": "tunnel"}],
  "default": "remote"}"""

/** Документ DPpass из частей: один профиль, маршрутизация, DNS. */
private fun ir(profile: String = REALITY, routing: String = "{}", dns: String = DOH): ConfigIr {
    val text = """{"format": "dppass.config", "format_version": 1, "profiles": [$profile], "routing": $routing, "dns": $dns}"""
    val r = ConfigLoader().load(text)
    return r.valueOrNull()?.ir ?: fail("документ теста не разобран: ${r.diagnostics.map { it.render() }}")
}

private fun corpus(name: String): ConfigIr =
    ConfigLoader().load(File(System.getProperty("dppass.repoRoot"), "tests/data/configs/$name").readText()).valueOrNull()!!.ir

private fun compile(ir: ConfigIr, withTun: Boolean = true, profile: Int = 0): Outcome<CompiledConfig> =
    XrayCompiler().compile(ir, CompilePlan(ir.profiles[profile].id, withTun))

private fun payload(ir: ConfigIr, withTun: Boolean = true, profile: Int = 0): JsonObject {
    val r = compile(ir, withTun, profile)
    val compiled = r.valueOrNull() ?: fail("не скомпилировано: ${r.diagnostics.map { it.render() }}")
    return Json.parse(compiled.payloadForEngine()) as JsonObject
}

/** Отказ: коды и пути ошибок (D-05 — путь обязателен). */
private fun errors(r: Outcome<*>): List<Pair<DiagCode, String?>> {
    assertTrue(r is Outcome.Failure, "ожидался отказ компиляции")
    return r.errors.map { it.code to it.path }
}

private operator fun JsonValue?.get(key: String): JsonValue? = (this as JsonObject)[key]
private val JsonValue?.items: List<JsonValue> get() = (this as JsonArray).items
private val JsonValue?.text: String get() = (this as JsonString).value
private val JsonValue?.int: Int? get() = (this as JsonNumber).toIntOrNull()

private fun rules(p: JsonObject): List<JsonValue> = p["routing"]["rules"].items
private fun ruleTags(p: JsonObject): List<String> = rules(p).map { it["ruleTag"].text }
private fun outbound(p: JsonObject, tag: String): JsonValue = p["outbounds"].items.single { it["tag"].text == tag }

/**
 * Компилятор IR → Xray 26.11.9 (D-24): смысл IR сохраняется или
 * компиляция отказывает с путём (D-05). Что ядро делает с результатом —
 * эталоны корпуса и шаг hostcheck «Xray» (`docs/TESTING.md`, «Эталоны Xray»);
 * здесь — решения самого компилятора.
 */
class XrayCompilerTest {
    private fun shareKey(n: Int) = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { n.toByte() })

    @Test
    fun socks4ProfilesCompileToDedicatedBridgeWithoutTransportOrPassword() {
        for (variant in listOf("socks4", "socks4a")) {
            val profile = """{"id":"s","name":"S","server":"192.0.2.1","port":1080,
                "protocol":{"type":"$variant","user_id":"test-user"},"security":{"type":"none"}}"""
            val input = ir(profile)
            val out = outbound(payload(input, withTun = false), "proxy")
            assertEquals("dppass:socks4", out["protocol"].text)
            assertEquals(JsonBool(variant == "socks4a"), out["settings"]["remote_dns"])
            assertEquals("test-user", out["settings"]["user_id"].text)
            assertNull(out["settings"]["password"])
            assertNull(out["streamSettings"])
            val writer = com.dpsmpx.dppass.config.ConfigWriter
            val saved = writer.write(input, com.dpsmpx.dppass.config.ConfigWriter.Mode.FULL)
            assertEquals(input, ConfigLoader().load(saved).valueOrNull()!!.ir)
            assertTrue(ConfigLoader().load(saved).valueOrNull()!!.sourceVersion == 11)
        }
    }

    @Test
    fun matrixLacksOnlyWhatXrayCannotExpress() {
        val diff = capabilityDiff(MockBackend.FULL, XrayBackend.CAPABILITIES)
        assertEquals(
            setOf(
                "feature:DNS_DOT", "feature:APP_RULES_IN_ENGINE", "feature:NETWORK_CONDITION",
                "feature:HYSTERIA2_CUSTOM_ALPN", "feature:HYSTERIA2_TLS_FINGERPRINT",
            ),
            diff.removed,
        )
        assertTrue(diff.added.isEmpty())
        assertEquals(XrayBackend.VERSION, XrayBackend.CAPABILITIES.backendVersion)
    }

    @Test
    fun compileIsDeterministicAndHidesPayload() {
        val a = compile(ir()).valueOrNull()!!
        val b = compile(ir()).valueOrNull()!!
        assertEquals(a.payloadForEngine(), b.payloadForEngine())
        assertEquals(a.checksum, b.checksum)
        assertEquals("xray" to XrayBackend.VERSION, a.backendId to a.backendVersion)
        assertTrue(UUID in a.payloadForEngine())
        assertFalse(UUID in a.toString())
    }

    @Test
    fun serviceProbeAlternativesAreExplicitIsolatedAndDoNotChangeNormalRoutes() {
        val document = ir(routing = """{"rules":[{"id":"direct","action":"direct","domain":["direct.example"]}]}""")
        val first = document.profiles.single()
        val second = first.copy(id = ProfileId("alt"), name = "Alternative")
        val input = document.copy(profiles = listOf(first, second))
        val local = LocalProxySpec(41235, Secret("u-local"), Secret("p-local-0123456789"))
        val plan = CompilePlan(first.id, false, local = local)
        val ordinary = XrayCompiler().compile(input, plan).valueOrNull()!!
        val withCandidate = XrayCompiler().compile(input, plan.copy(serviceProbeCandidates = listOf(second.id))).valueOrNull()!!
        assertTrue(ordinary.serviceProbeCandidates.isEmpty())
        val alt = withCandidate.serviceProbeCandidates.single()
        assertEquals(second.id, alt.profileId)
        assertEquals("dppass:service-probe:0", alt.tag)
        val a = Json.parse(ordinary.payloadForEngine()) as JsonObject
        val b = Json.parse(withCandidate.payloadForEngine()) as JsonObject
        assertEquals(a["inbounds"], b["inbounds"])
        assertEquals(a["routing"], b["routing"])
        assertEquals(a["dns"], b["dns"])
        assertEquals(a["outbounds"].items, b["outbounds"].items.dropLast(1))
        assertEquals(alt.tag, b["outbounds"].items.last()["tag"].text)
        assertFalse(alt.tag in Json.write(b["routing"]!!))
        for (invalid in listOf(
            plan.copy(serviceProbeCandidates = listOf(first.id)),
            plan.copy(serviceProbeCandidates = listOf(second.id, second.id)),
            plan.copy(serviceProbeCandidates = listOf(ProfileId("absent"))),
            plan.copy(local = null, withTun = true, serviceProbeCandidates = listOf(second.id)),
            plan.copy(splitClientHello = true, serviceProbeCandidates = listOf(second.id)),
        )) {
            assertTrue(XrayCompiler().compile(input, invalid) is Outcome.Failure)
        }
    }

    @Test
    fun xrayLogIsOff() {
        // Журнал DPpass — только Logger с редактированием (D-11); журнал доступа Xray писал бы адреса.
        val log = payload(ir())["log"]
        assertEquals("none", log["loglevel"].text)
        assertEquals(Json.bool(false), log["dnsLog"])
    }

    @Test
    fun tunInboundIsNamedSoXrayDoesNotEnumerateInterfaces() {
        // Найдено на устройстве (Android 15): без имени Xray подбирает его через net.Interfaces(),
        // netlink приложениям запрещён — «failed to build inbound handler for protocol tun».
        val tun = payload(ir())["inbounds"].items.single()
        assertEquals(XrayBackend.TUN_NAME, tun["settings"]["name"].text)
        assertTrue(XrayBackend.TUN_NAME.length in 1..15, "IFNAMSIZ")
    }

    @Test
    fun proxyTrafficCountersAreOn() {
        // TrafficStats сессии — из счётчиков исходящего proxy; без них мост не запускает ядро (D-25).
        for (withTun in listOf(true, false)) {
            val p = payload(ir(), withTun)
            assertEquals(JsonObject(emptyMap()), p["stats"])
            assertEquals(Json.bool(true), p["policy"]["system"]["statsOutboundUplink"])
            assertEquals(Json.bool(true), p["policy"]["system"]["statsOutboundDownlink"])
        }
    }

    @Test
    fun defaultActionIsFirstOutbound() {
        for (action in RouteAction.entries) {
            val p = payload(ir(routing = """{"default": "${action.name.lowercase()}"}"""))
            assertEquals(XrayBackend.outboundTag(action), p["outbounds"].items.first()["tag"].text, "$action")
        }
    }

    @Test
    fun userRulesKeepOrderAndIdsAfterSystemRules() {
        val p = payload(
            ir(
                routing = """{"rules": [
                  {"id": "ads", "action": "block", "domain_suffix": ["ads.example.com"], "domain": ["exact.example.com"],
                   "domain_keyword": ["tracker"], "geosite": ["category-ads"]},
                  {"id": "net", "action": "direct", "ip_cidr": ["198.51.100.0/24"], "geoip": ["ru"],
                   "port": ["443", "8000-8080"], "protocol": ["tcp"]}]}""",
            ),
        )
        assertEquals(listOf("dppass:dns-hijack", "dppass:dns:remote", "ads", "net"), ruleTags(p))
        val (ads, net) = rules(p).takeLast(2)
        assertEquals(
            setOf("full:exact.example.com", "domain:ads.example.com", "keyword:tracker", "geosite:category-ads"),
            ads["domain"].items.map { it.text }.toSet(),
        )
        assertEquals("block", ads["outboundTag"].text)
        assertEquals(listOf("198.51.100.0/24", "geoip:ru"), net["ip"].items.map { it.text })
        assertEquals("443,8000-8080", net["port"].text)
        assertEquals("tcp", net["network"].text)
        assertEquals("direct", net["outboundTag"].text)
    }

    @Test
    fun leadingAppRulesStayInVpnService() {
        val p = payload(
            ir(
                routing = """{"rules": [
                  {"id": "bank", "action": "direct", "apps": ["com.example.bank"]},
                  {"id": "ads", "action": "block", "domain_suffix": ["ads.example.com"]}]}""",
            ),
        )
        assertFalse("bank" in ruleTags(p))
        assertTrue("ads" in ruleTags(p))
    }

    @Test
    fun appRuleAfterOtherRuleIsRejected() {
        val r = compile(
            ir(
                routing = """{"rules": [
                  {"id": "ads", "action": "block", "domain_suffix": ["ads.example.com"]},
                  {"id": "bank", "action": "direct", "apps": ["com.example.bank"]}]}""",
            ),
        )
        assertEquals(listOf(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED to "$.routing.rules"), errors(r))
    }

    @Test
    fun networkConditionIsRejectedWithPath() {
        val r = compile(ir(routing = """{"rules": [{"id": "m", "action": "direct", "network": ["mobile"]}]}"""))
        assertEquals(listOf(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED to "$.routing.rules[0].network"), errors(r))
    }

    @Test
    fun dnsOverTlsIsRejectedWithPath() {
        val r = compile(
            ir(
                dns = """{"servers": [{"id": "dot", "type": "tls", "address": "192.0.2.53:853", "server_name": "dns.example.net",
                  "route": "tunnel"}], "default": "dot"}""",
            ),
        )
        assertEquals(listOf(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED to "$.dns.servers[0]"), errors(r))
    }

    @Test
    fun dnsRulesFirstMatchWinsWithoutFallback() {
        val p = payload(
            ir(
                dns = """{"servers": [
                  {"id": "remote", "type": "https", "url": "https://dns.example.net/dns-query", "route": "tunnel"},
                  {"id": "local", "type": "system", "route": "direct"},
                  {"id": "domestic", "type": "udp", "address": "192.0.2.53", "route": "direct"}],
                  "default": "remote",
                  "rules": [{"domain_suffix": ["example.ru"], "server": "local"}, {"domain": ["www.example.org"], "server": "domestic"}]}""",
            ),
        )
        val dns = p["dns"]
        val servers = dns["servers"].items
        // По записи на правило в порядке правил, сервер по умолчанию — последним и единственным запасным.
        assertEquals(listOf("dns:local", "dns:domestic", "dns:remote"), servers.map { it["tag"].text })
        assertEquals(listOf("domain:example.ru"), servers[0]["domains"].items.map { it.text })
        assertEquals(listOf("full:www.example.org"), servers[1]["domains"].items.map { it.text })
        for (s in servers.take(2)) {
            assertEquals(Json.bool(true), s["skipFallback"])
            assertEquals(Json.bool(true), s["finalQuery"])
        }
        assertEquals(null, servers[2]["skipFallback"])
        assertEquals(null, servers[2]["domains"])
        assertEquals(Json.bool(true), servers[2]["finalQuery"])
        assertEquals(Json.bool(true), dns["disableFallbackIfMatch"])
        assertEquals("localhost", servers[0]["address"].text)
        assertEquals("192.0.2.53" to 53, servers[1]["address"].text to servers[1]["port"].int)
    }

    @Test
    fun dnsHijackAnyAddressOnLinux() {
        val config = ir()
        fun hijack(compiler: XrayCompiler, withTun: Boolean = true): JsonValue? {
            val c = compiler.compile(config, CompilePlan(config.profiles[0].id, withTun)).valueOrNull()!!
            return rules(Json.parse(c.payloadForEngine()) as JsonObject).firstOrNull { it["ruleTag"].text == "dppass:dns-hijack" }
        }
        // По умолчанию (Android) — только адрес TUN: его даёт приложениям VpnService.
        val tunOnly = hijack(XrayCompiler())!!
        assertEquals(listOf(XrayBackend.TUN_DNS4), tunOnly["ip"].items.map { it.text })
        assertEquals("53", tunOnly["port"].text)
        // На Linux (D-74) — порт 53 любого адреса из TUN: резолвер роутера не уходит мимо туннеля.
        val any = hijack(XrayCompiler(dnsHijackAnyAddress = true))!!
        assertNull(any["ip"])
        assertEquals("53", any["port"].text)
        assertEquals(listOf(XrayBackend.TAG_TUN_IN), any["inboundTag"].items.map { it.text })
        assertEquals(XrayBackend.TAG_DNS_OUT, any["outboundTag"].text)
        // Без TUN перехватывать нечего — и флаг правила не добавляет.
        assertNull(hijack(XrayCompiler(dnsHijackAnyAddress = true), withTun = false))
    }

    @Test
    fun systemTunOnWindowsCarriesAdapterSettings() {
        val config = ir()
        val system = SystemTun(
            addresses = listOf(HostAddress(IpAddress.parse("172.19.0.1")!!, 30), HostAddress(IpAddress.parse("fdfe:dcba:9876::1")!!, 126)),
            routes = listOf(Cidr.ALL_V4, Cidr.ALL_V6),
            dns = listOf(IpAddress.parse(XrayBackend.TUN_DNS4)!!),
        )
        fun tun(plan: CompilePlan): JsonObject {
            val c = XrayCompiler(dnsHijackAnyAddress = true).compile(config, plan).valueOrNull()!!
            return (Json.parse(c.payloadForEngine()) as JsonObject)["inbounds"].items.first { it["tag"].text == XrayBackend.TAG_TUN_IN } as JsonObject
        }
        // Windows (D-97): адаптер, его адреса, маршруты, DNS, привязка сокетов и фильтры WFP — во входе TUN.
        val s = tun(CompilePlan(config.profiles[0].id, withTun = true, systemTun = system))["settings"]
        assertEquals(XrayBackend.TUN_NAME, s["name"].text)
        assertEquals(listOf("172.19.0.1/30", "fdfe:dcba:9876::1/126"), s["gateway"].items.map { it.text }, "адрес хоста, а не номер сети")
        assertEquals(listOf("0.0.0.0/0", "::/0"), s["autoSystemRoutingTable"].items.map { it.text })
        assertEquals(listOf(XrayBackend.TUN_DNS4), s["dns"].items.map { it.text })
        assertEquals("auto", s["autoOutboundsInterface"].text)
        assertEquals(listOf("dns", "misconfigtun"), s["autoSystemWfpBlockLeak"].items.map { it.text })
        // Через устройство раздачи (D-102) — сеть, где оно ответило, а не выбор ядра по маршрутам.
        val viaUsb = tun(CompilePlan(config.profiles[0].id, withTun = true, systemTun = system.copy(outboundsInterface = "Ethernet 3")))["settings"]
        assertEquals("Ethernet 3", viaUsb["autoOutboundsInterface"].text)
        assertFailsWith<IllegalArgumentException> { system.copy(outboundsInterface = " ") }
        assertFailsWith<IllegalArgumentException> { system.copy(outboundsInterface = "Wi-Fi\n") }
        // Android и Linux: TUN даёт платформа — полей Windows во входе нет.
        val plain = tun(CompilePlan(config.profiles[0].id, withTun = true))["settings"] as JsonObject
        assertEquals(setOf("name", "mtu"), plain.fields.keys)
        // TUN ядра без TUN в плане — отказ, а не вход, который никто не ждёт.
        val r = XrayCompiler().compile(config, CompilePlan(config.profiles[0].id, withTun = false, systemTun = system))
        assertIs<Outcome.Failure>(r)
        assertTrue(r.errors.any { it.code == DiagCode.CAPABILITY_FEATURE_UNSUPPORTED && it.message.contains("D-97") })
        // DNS вне маршрутов фильтр «dns» закрыл бы — такой TUN не строится.
        assertFailsWith<IllegalArgumentException> { system.copy(routes = listOf(Cidr.parse("10.0.0.0/8")!!.cidr)) }
    }

    @Test
    fun dnsQueriesFollowTheirRouteBeforeUserRules() {
        val p = payload(
            ir(
                routing = """{"rules": [{"id": "all-direct", "action": "direct", "ip_cidr": ["0.0.0.0/0"]}]}""",
                dns = """{"servers": [
                  {"id": "remote", "type": "https", "url": "https://dns.example.net/dns-query", "route": "tunnel"},
                  {"id": "remote-tcp", "type": "tcp", "address": "dns.example.net:53", "route": "tunnel"},
                  {"id": "doh-direct", "type": "https", "url": "https://dns.example.org/dns-query", "route": "direct"},
                  {"id": "tcp-direct", "type": "tcp", "address": "192.0.2.54", "route": "direct"},
                  {"id": "udp-direct", "type": "udp", "address": "192.0.2.53", "route": "direct"}],
                  "default": "remote",
                  "rules": [
                    {"domain_suffix": ["a.example.com"], "server": "remote-tcp"},
                    {"domain_suffix": ["b.example.com"], "server": "doh-direct"},
                    {"domain_suffix": ["c.example.com"], "server": "tcp-direct"},
                    {"domain_suffix": ["d.example.com"], "server": "udp-direct"}]}""",
            ),
        )
        val addresses = p["dns"]["servers"].items.associate { it["tag"].text to it["address"].text }
        assertEquals("tcp://dns.example.net:53", addresses["dns:remote-tcp"])
        // Мимо диспетчера ядра (+local): маршрутизация их не видит, правила им не нужны.
        assertEquals("https+local://dns.example.org/dns-query", addresses["dns:doh-direct"])
        assertEquals("tcp+local://192.0.2.54:53", addresses["dns:tcp-direct"])
        // Через диспетчер — правило по тегу сервера раньше правил пользователя: «всё напрямую»
        // не уводит запросы туннельного DNS мимо туннеля (T4).
        assertEquals(
            listOf("dppass:dns-hijack", "dppass:dns:remote", "dppass:dns:remote-tcp", "dppass:dns:udp-direct", "all-direct"),
            ruleTags(p),
        )
        val byTag = rules(p).associateBy { it["ruleTag"].text }
        assertEquals("proxy", byTag["dppass:dns:remote"]["outboundTag"].text)
        assertEquals("proxy", byTag["dppass:dns:remote-tcp"]["outboundTag"].text)
        assertEquals("direct", byTag["dppass:dns:udp-direct"]["outboundTag"].text)
        assertEquals(listOf("dns:udp-direct"), byTag["dppass:dns:udp-direct"]["inboundTag"].items.map { it.text })
    }

    @Test
    fun udpDnsDirectByNameIsRejected() {
        val r = compile(
            ir(
                dns = """{"servers": [
                  {"id": "remote", "type": "https", "url": "https://dns.example.net/dns-query", "route": "tunnel"},
                  {"id": "domestic", "type": "udp", "address": "dns.example.ru", "route": "direct"}],
                  "default": "remote", "rules": [{"domain_suffix": ["example.ru"], "server": "domestic"}]}""",
            ),
        )
        assertEquals(listOf(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED to "$.dns.servers[1]"), errors(r))
    }

    @Test
    fun hysteria2TlsOptionsXrayWouldIgnoreAreRejected() {
        val r = compile(
            ir(
                profile = """{"id": "hy2", "name": "H", "server": "192.0.2.30", "port": 8443,
                  "protocol": {"type": "hysteria2", "password": "test-password-2"}, "transport": {"type": "native"},
                  "security": {"type": "tls", "server_name": "hy2.example.com", "alpn": ["h2"], "fingerprint": "chrome"}}""",
            ),
        )
        assertEquals(
            setOf(
                DiagCode.CAPABILITY_FEATURE_UNSUPPORTED to "$.profiles[0].security.alpn",
                DiagCode.CAPABILITY_FEATURE_UNSUPPORTED to "$.profiles[0].security.fingerprint",
            ),
            errors(r).toSet(),
        )
    }

    @Test
    fun hysteria2ShortObfsPasswordIsRejected() {
        val base = corpus("valid-multi.json")
        val profile = base.profiles[3]
        val protocol = (profile.protocol as ProtocolSpec.Hysteria2).copy(obfsPassword = Secret("abc"))
        val r = compile(base.copy(profiles = listOf(profile.copy(protocol = protocol))))
        assertEquals(listOf(DiagCode.PASSWORD_FORMAT_INVALID to "$.profiles[0].protocol.obfs_password"), errors(r))
    }

    @Test
    fun hysteria2CompilesToHysteriaTransportWithSalamander() {
        val p = payload(corpus("valid-multi.json"), profile = 3)
        val proxy = outbound(p, "proxy")
        assertEquals("hysteria", proxy["protocol"].text)
        assertEquals(2, proxy["settings"]["version"].int)
        val stream = proxy["streamSettings"]
        assertEquals("hysteria", stream["network"].text)
        assertEquals("test-password-2", stream["hysteriaSettings"]["auth"].text)
        assertEquals("salamander", stream["finalmask"]["udp"].items.single()["type"].text)
    }

    @Test
    fun upstreamHysteria2UsesTheNativeBridgeOutbound() {
        val profile = """{"id":"hy2","name":"H","server":"192.0.2.30","port":8443,
            "protocol":{"type":"hysteria2","password":"test-password-2","backend":"upstream"},
            "transport":{"type":"native"},"security":{"type":"tls","server_name":"hy2.example.test"}}"""
        val proxy = outbound(payload(ir(profile = profile)), "proxy")
        assertEquals("dppass:upstream-hysteria2", proxy["protocol"].text)
        assertEquals("192.0.2.30", proxy["settings"]["address"].text)
        assertEquals(8443, proxy["settings"]["port"].int)
        assertEquals("hy2.example.test", proxy["settings"]["server_name"].text)
        assertEquals("test-password-2", proxy["settings"]["auth"].text)
    }

    @Test
    fun externalProxiesUseTheMatchingOutboundAndCredentials() {
        for ((type, protocol) in listOf("socks5" to "socks", "http-proxy" to "http")) {
            val profile = """{"id":"test","name":"Test","server":"192.0.2.30","port":1080,
                "protocol":{"type":"$type","user":"test-user","password":"test-password"},
                "transport":{"type":"tcp"},"security":{"type":"none"}}"""
            val proxy = outbound(payload(ir(profile = profile)), "proxy")
            assertEquals(protocol, proxy["protocol"].text)
            assertEquals("test-user", proxy["settings"]["user"].text)
            assertEquals("test-password", proxy["settings"]["pass"].text)
        }
    }

    // D-55: устройство раздачи — исходящий socks с паролем ко входу раздачи другого DPpass,
    // без надстроек транспорта (вход раздачи их не принимает, D-51).
    @Test
    fun relayDeviceCompilesToProtectedSs2022() {
        val base = ir()
        val relay = base.profiles.single().copy(
            id = ProfileId("relay.test"),
            name = "Устройство",
            endpoint = Endpoint(Host.Ip(IpAddress.parse("192.168.43.1")!!), 41234),
            protocol = ProtocolSpec.Shadowsocks(com.dpsmpx.dppass.config.ShadowsocksMethod.BLAKE3_AES_256_GCM, Secret("${shareKey(1)}:${shareKey(2)}")),
            transport = TransportSpec.Tcp,
            security = SecuritySpec.None,
        )
        val proxy = outbound(payload(base.copy(profiles = listOf(relay))), "proxy")
        assertEquals("shadowsocks", proxy["protocol"].text)
        assertEquals("192.168.43.1", proxy["settings"]["address"].text)
        assertEquals(41234, proxy["settings"]["port"].int)
        assertEquals("2022-blake3-aes-256-gcm", proxy["settings"]["method"].text)
        assertEquals("${shareKey(1)}:${shareKey(2)}", proxy["settings"]["password"].text)
        assertEquals("raw", proxy["streamSettings"]["network"].text)
        assertEquals("none", proxy["streamSettings"]["security"].text)
    }

    @Test
    fun shadowsocksKeyIsStandardBase64WithPadding() {
        // Xray читает ключ StdEncoding, а не сумев — молча берёт байты строки (D-05: только явно).
        val p = payload(
            ir(
                profile = """{"id": "ss", "name": "S", "server": "192.0.2.40", "port": 8388,
                  "protocol": {"type": "shadowsocks", "method": "2022-blake3-aes-128-gcm", "password": "AAECAwQFBgcICQoLDA0ODw"},
                  "transport": {"type": "tcp"}, "security": {"type": "none"}}""",
            ),
        )
        assertEquals("AAECAwQFBgcICQoLDA0ODw==", outbound(p, "proxy")["settings"]["password"].text)
    }

    @Test
    fun classicShadowsocksPasswordIsPassedUnchanged() {
        val p = payload(
            ir(
                profile = """{"id": "ss", "name": "S", "server": "192.0.2.40", "port": 8388,
                  "protocol": {"type": "shadowsocks", "method": "aes-256-gcm", "password": "literal:password"},
                  "transport": {"type": "tcp"}, "security": {"type": "none"}}""",
            ),
        )
        val settings = outbound(p, "proxy")["settings"]
        assertEquals("aes-256-gcm", settings["method"].text)
        assertEquals("literal:password", settings["password"].text)
    }

    @Test
    fun visionUdp443OnlyWhenProfileRequiresIt() {
        for ((flow, expected) in listOf("vision" to "xtls-rprx-vision", "vision_udp443" to "xtls-rprx-vision-udp443")) {
            val profile = """{"id":"v","name":"Vision","server":"192.0.2.20","port":443,
                "protocol":{"type":"vless","id":"$UUID","flow":"$flow"},
                "transport":{"type":"tcp"},"security":{"type":"tls","server_name":"example.com"}}"""
            val settings = outbound(payload(ir(profile = profile)), "proxy")["settings"]
            assertEquals(expected, settings["flow"].text)
        }
    }

    @Test
    fun visionOutsideTcpTlsIsRejectedEvenPastTheValidator() {
        // Профиль мог прийти в IR мимо документа; компилятор не полагается на проверку разбора.
        val base = ir()
        val bad = base.copy(
            profiles = listOf(
                base.profiles[0].copy(
                    transport = TransportSpec.WebSocket("/ws", null),
                    security = SecuritySpec.Tls("www.example.com", emptyList(), null),
                ),
            ),
        )
        assertEquals(listOf(DiagCode.FLOW_REQUIRES_TCP_TLS to "$.profiles[0].protocol.flow"), errors(compile(bad)))
    }

    @Test
    fun domainResolutionIsOnePassFromTun() {
        val never = ir(routing = """{"domain_resolution": "never"}""")
        val ifNoMatch = ir(routing = """{"domain_resolution": "if_no_domain_match"}""")
        assertEquals("AsIs", payload(never)["routing"]["domainStrategy"].text)
        // Из TUN у соединения всегда есть адрес: повтор по IP Xray сделал бы с адресами своего DNS.
        assertEquals("AsIs", payload(ifNoMatch, withTun = true)["routing"]["domainStrategy"].text)
        assertEquals("IPIfNonMatch", payload(ifNoMatch, withTun = false)["routing"]["domainStrategy"].text)
    }

    @Test
    fun addressStrategyAnswersAppsAndGuidesDirect() {
        val expected = mapOf(
            "dual" to ("UseIP" to "ForceIP"),
            "prefer_ipv4" to ("UseIP" to "ForceIPv4v6"),
            "prefer_ipv6" to ("UseIP" to "ForceIPv6v4"),
            "ipv4_only" to ("UseIPv4" to "ForceIPv4"),
            "ipv6_only" to ("UseIPv6" to "ForceIPv6"),
        )
        for ((strategy, want) in expected) {
            val p = payload(
                ir(
                    dns = """{"servers": [{"id": "remote", "type": "https", "url": "https://dns.example.net/dns-query",
                      "route": "tunnel"}], "default": "remote", "strategy": "$strategy"}""",
                ),
            )
            val direct = outbound(p, "direct")["streamSettings"]["sockopt"]["domainStrategy"].text
            assertEquals(want, p["dns"]["queryStrategy"].text to direct, strategy)
        }
    }

    @Test
    fun tunInboundAndDnsHijackOnlyWithTun() {
        val withTun = payload(ir(), withTun = true)
        val tun = withTun["inbounds"].items.single()
        assertEquals(XrayBackend.TAG_TUN_IN, tun["tag"].text)
        assertEquals("tun", tun["protocol"].text)
        assertEquals(XrayBackend.TUN_MTU, tun["settings"]["mtu"].int)
        // Имя из TLS/HTTP/QUIC — только для правил: соединение идёт на адрес, выбранный приложением.
        assertEquals(Json.bool(true), tun["sniffing"]["routeOnly"])
        val hijack = rules(withTun).first()
        assertEquals(listOf(XrayBackend.TUN_DNS4), hijack["ip"].items.map { it.text })
        assertEquals(XrayBackend.TAG_DNS_OUT, hijack["outboundTag"].text)
        assertEquals("dns", outbound(withTun, XrayBackend.TAG_DNS_OUT)["protocol"].text)

        val noTun = payload(ir(), withTun = false)
        assertTrue(noTun["inbounds"].items.isEmpty())
        assertFalse(noTun["outbounds"].items.any { it["tag"].text == XrayBackend.TAG_DNS_OUT })
        assertFalse("dppass:dns-hijack" in ruleTags(noTun))
    }

    @Test
    fun certificateCheckCannotBeDisabled() {
        val multi = corpus("valid-multi.json")
        for (i in multi.profiles.indices) {
            val text = compile(multi, profile = i).valueOrNull()!!.payloadForEngine()
            for (field in listOf("allowInsecure", "pinnedPeerCertSha256", "verifyPeerCertByName", "disableSystemRoot")) {
                assertFalse("\"$field\"" in text, "${multi.profiles[i].id}: $field (T5)")
            }
        }
    }

    @Test
    fun geoCodesAreCheckedAgainstTheInstalledSet() {
        // D-27: кода, атрибута или сочетания атрибутов нет в наборе геоданных ядра —
        // отказ с путём правила, а не условие, которое молча никогда не сработает (D-05).
        val set = GeodataManifest(
            "v0.0.0-20260101000000-0123456789ab", "0123456789ab", "2026-01", emptyList(), setOf("aa", "private"),
            mapOf(
                "example-a" to listOf(setOf("ads")),
                "example-plain" to emptyList(),
                "example-both" to listOf(setOf("ads", "cn")),
                // @ads и @cn есть, но у разных правил: @ads@cn ядро не выберет ни одного.
                "example-split" to listOf(setOf("ads"), setOf("cn")),
            ),
        )
        val routing = """{"rules": [
            {"id": "known", "action": "direct", "geoip": ["aa", "private"],
             "geosite": ["example-a", "example-a@ads", "example-plain", "example-both@cn@ads", "example-both@cn", "example-split@ads", "example-split@cn"]},
            {"id": "unknown-ip", "action": "direct", "geoip": ["zz"]},
            {"id": "unknown-site", "action": "block", "geosite": ["example-b"]},
            {"id": "unknown-attr", "action": "block", "geosite": ["example-a@cn"]},
            {"id": "split-attrs", "action": "block", "geosite": ["example-split@ads@cn"]}]}"""
        val dns = """{"servers": [{"id": "remote", "type": "https", "url": "https://dns.example.net/dns-query", "route": "tunnel"}],
            "default": "remote", "rules": [{"geosite": ["example-z"], "server": "remote"}]}"""
        val geo = ir(routing = routing, dns = dns)
        fun compileWith(codes: GeodataCodes) = XrayCompiler(geodata = codes).compile(geo, CompilePlan(geo.profiles[0].id, withTun = true))

        assertEquals(
            setOf(
                DiagCode.GEO_CODE_UNKNOWN to "$.routing.rules[1].geoip",
                DiagCode.GEO_CODE_UNKNOWN to "$.routing.rules[2].geosite",
                DiagCode.GEO_CODE_UNKNOWN to "$.routing.rules[3].geosite",
                DiagCode.GEO_CODE_UNKNOWN to "$.routing.rules[4].geosite",
                DiagCode.GEO_CODE_UNKNOWN to "$.dns.rules[0].geosite",
            ),
            errors(compileWith(GeodataCodes.Installed(set))).toSet(),
        )
        val split = compileWith(GeodataCodes.Installed(set)).diagnostics.single { it.path == "$.routing.rules[4].geosite" }
        assertTrue("нет правила со всеми атрибутами @ads@cn сразу" in split.message, split.message)
        val missing = errors(compileWith(GeodataCodes.Missing("в приложении нет набора")))
        assertTrue(missing.all { it.first == DiagCode.GEODATA_UNAVAILABLE }, "$missing")
        assertEquals(7, missing.size, "каждое условие geoip/geosite — с путём: $missing")
        assertTrue(compileWith(GeodataCodes.Unchecked).isSuccess, "без набора коды проверяет само ядро")
        val known = ir(routing = """{"rules": [{"id": "known", "action": "direct", "geoip": ["aa"], "geosite": ["example-a@ads"]}]}""")
        assertTrue(XrayCompiler(geodata = GeodataCodes.Installed(set)).compile(known, CompilePlan(known.profiles[0].id, true)).isSuccess)
    }

    /** D-51: раздача — вход SOCKS/HTTP с паролем только на адресах раздачи и только для клиентов раздачи. */
    @Test
    fun localProxyListensOnlyOnLoopbackWithPasswordAndOnlyWithoutTun() {
        // D-95: подключение без VPN — вход только на 127.0.0.1, с паролем, без TUN рядом.
        val gi = ir(routing = """{"rules": [{"id": "net", "action": "direct", "domain": ["net.example.com"]}]}""")
        val local = LocalProxySpec(41235, Secret("u-local"), Secret("p-local-0123456789"))
        val p = Json.parse(XrayCompiler().compile(gi, CompilePlan(gi.profiles[0].id, false, local = local)).valueOrNull()!!.payloadForEngine()) as JsonObject
        val inb = p["inbounds"].items.single()
        assertEquals("dppass:local", inb["tag"].text)
        assertEquals("socks", inb["protocol"].text)
        assertEquals("127.0.0.1", inb["listen"].text, "только loopback — не 0.0.0.0 и не адрес сети")
        assertEquals(41235, inb["port"].int)
        assertEquals("password", inb["settings"]["auth"].text)
        assertEquals("u-local", inb["settings"]["accounts"].items.single()["user"].text)
        assertEquals("p-local-0123456789", inb["settings"]["accounts"].items.single()["pass"].text)
        assertEquals("127.0.0.1", inb["settings"]["ip"].text, "UDP ASSOCIATE — тоже на loopback")
        // Правила пользователя действуют и для прокси; перехвата DNS у TUN — нет.
        assertNull(rules(p).single { it["ruleTag"].text == "net" }["inboundTag"])
        assertTrue(rules(p).none { it["ruleTag"]?.text == "dppass:dns-hijack" })
        // С TUN — отказ: приложение вне туннеля обошло бы через прокси выбор приложений.
        val both = XrayCompiler().compile(gi, CompilePlan(gi.profiles[0].id, true, local = local))
        assertTrue(both is Outcome.Failure && both.errors.single().code == DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, both.toString())
        assertFailsWith<IllegalArgumentException>("без пароля входа не бывает") { LocalProxySpec(41235, Secret("u"), Secret("")) }
        assertFailsWith<IllegalArgumentException>("порт ниже 1024") { LocalProxySpec(80, Secret("u"), Secret("p")) }
    }

    @Test
    fun shareRequiresDistinctDecodedServerAndClientKeys() {
        val hotspot = ShareSpec.Endpoint(IpAddress.parse("192.168.43.1")!!, 24)
        val share = ShareSpec(listOf(hotspot), 41234, Secret(shareKey(1)), Secret(shareKey(2)))
        assertFailsWith<IllegalArgumentException> { share.copy(password = share.user) }
        val guest = ShareSpec.Account(Secret("guest"), Secret(shareKey(2).trimEnd('=')))
        assertFailsWith<IllegalArgumentException> { share.copy(guests = listOf(guest)) }
    }

    @Test
    fun shareInboundsListenOnlyOnTetherAddressesWithAuth() {
        val gi = ir(routing = """{"rules": [{"id": "net", "action": "direct", "domain": ["net.example.com"]}]}""")
        val hotspot = ShareSpec.Endpoint(IpAddress.parse("192.168.43.1")!!, 24)
        val usb = ShareSpec.Endpoint(IpAddress.parse("192.168.42.129")!!, 24)
        val share = ShareSpec(listOf(hotspot, usb), 41234, Secret(shareKey(1)), Secret(shareKey(2)))
        val p = Json.parse(XrayCompiler().compile(gi, CompilePlan(gi.profiles[0].id, true, share)).valueOrNull()!!.payloadForEngine()) as JsonObject
        val inbounds = p["inbounds"].items
        assertEquals(listOf("tun-in", "dppass:share-0", "dppass:share-1"), inbounds.map { it["tag"].text })
        for ((i, e) in share.endpoints.withIndex()) {
            val inb = inbounds[i + 1]
            assertEquals("shadowsocks", inb["protocol"].text)
            assertEquals(e.address.toString(), inb["listen"].text, "только адрес раздачи — не 0.0.0.0")
            assertEquals(41234, inb["port"].int)
            assertEquals("2022-blake3-aes-256-gcm", inb["settings"]["method"].text)
            assertEquals(shareKey(1), inb["settings"]["password"].text)
            assertEquals(shareKey(2), inb["settings"]["clients"].items.single()["password"].text)
        }
        // D-56: у сопряжённых устройств — свои входы рядом с основным.
        val paired = share.copy(guests = listOf(ShareSpec.Account(Secret("d-guest01"), Secret(shareKey(3)))))
        val pp = Json.parse(XrayCompiler().compile(gi, CompilePlan(gi.profiles[0].id, true, paired)).valueOrNull()!!.payloadForEngine()) as JsonObject
        assertEquals(listOf(shareKey(2), shareKey(3)), pp["inbounds"].items[1]["settings"]["clients"].items.map { it["password"].text })
        // Первое правило: на вход раздачи — только клиенты из подсетей раздачи, не сам телефон.
        val first = rules(p).first()
        assertEquals("dppass:share-guard", first["ruleTag"].text)
        assertEquals(listOf("dppass:share-0", "dppass:share-1"), first["inboundTag"].items.map { it.text })
        assertEquals("block", first["outboundTag"].text)
        val refused = first["source"].items.map { Cidr.parse(it.text)!!.cidr }
        fun refused(ip: String) = refused.any { IpAddress.parse(ip)!! in it }
        assertFalse(refused("192.168.43.17"), "клиент точки доступа")
        assertFalse(refused("192.168.42.200"), "клиент USB-модема")
        assertTrue(refused("192.168.43.1"), "адрес самого телефона")
        assertTrue(refused("192.168.42.129"), "адрес самого телефона")
        assertTrue(refused("192.168.1.5"), "адрес телефона в домашнем Wi-Fi")
        assertTrue(refused("127.0.0.1"))
        assertTrue(refused("10.0.0.2"))
        assertTrue(refused("203.0.113.5"))
        assertTrue(refused("fd00::1"))
        // Правила пользователя действуют и для раздачи (правило без inboundTag).
        assertNull(rules(p).single { it["ruleTag"].text == "net" }["inboundTag"])
        // Без раздачи — ни входа, ни правила.
        val plain = payload(gi)
        assertEquals(listOf("tun-in"), plain["inbounds"].items.map { it["tag"].text })
        assertTrue(ruleTags(plain).none { it.startsWith("dppass:share") })
        // Адрес или подсеть не частные, подсеть без места для клиентов, порт ниже 1024 — раздачу не построить.
        assertFailsWith<IllegalArgumentException> { ShareSpec.Endpoint(IpAddress.parse("203.0.113.5")!!, 24) }
        assertFailsWith<IllegalArgumentException> { ShareSpec.Endpoint(IpAddress.parse("127.0.0.1")!!, 8) }
        assertFailsWith<IllegalArgumentException> { ShareSpec.Endpoint(IpAddress.parse("192.168.43.1")!!, 8) }
        assertFailsWith<IllegalArgumentException> { ShareSpec.Endpoint(IpAddress.parse("192.168.43.1")!!, 32) }
        assertFailsWith<IllegalArgumentException> { ShareSpec(listOf(hotspot), 80, Secret("u"), Secret("p")) }
        assertFailsWith<IllegalArgumentException> { ShareSpec(listOf(hotspot, hotspot), 41234, Secret("u"), Secret("p")) }
        // D-56: логин сопряжённого не повторяет другой — ядро держит входы по логину.
        assertFailsWith<IllegalArgumentException> {
            ShareSpec(listOf(hotspot), 41234, Secret("u"), Secret("p"), listOf(ShareSpec.Account(Secret("u"), Secret("q"))))
        }
    }

    /**
     * D-51, T11: «напрямую» для клиентов раздачи — свой исходящий, закрытый для
     * loopback телефона; правила те же, что у телефона. Без раздачи
     * конфигурация не меняется.
     */
    @Test
    fun shareDirectIsClosedToPhoneLoopback() {
        val routing = """{"default": "direct", "rules": [{"id": "net", "action": "direct", "domain": ["net.example.com"]}, """ +
            """{"id": "ads", "action": "block", "domain": ["ads.example.com"]}, {"id": "far", "action": "proxy", "domain": ["far.example.com"]}]}"""
        val gi = ir(routing = routing)
        val share = ShareSpec(listOf(ShareSpec.Endpoint(IpAddress.parse("192.168.43.1")!!, 24)), 41234, Secret(shareKey(1)), Secret(shareKey(2)))
        val p = Json.parse(XrayCompiler().compile(gi, CompilePlan(gi.profiles[0].id, true, share)).valueOrNull()!!.payloadForEngine()) as JsonObject
        val outbounds = p["outbounds"].items
        val direct = outbounds.single { it["tag"].text == "direct" }
        val forShare = outbounds.single { it["tag"].text == XrayBackend.TAG_DIRECT_SHARE }
        assertEquals("freedom", forShare["protocol"].text)
        assertEquals(direct["streamSettings"], forShare["streamSettings"], "имя резолвится так же, как у direct (T4)")
        val closed = forShare["settings"]["finalRules"].items.single()
        assertEquals("block", closed["action"].text)
        assertEquals(listOf("127.0.0.0/8", "0.0.0.0/8", "::1/128", "::/128"), closed["ip"].items.map { it.text })
        assertNull(direct["settings"], "у direct телефона ограничений нет: DNS-сервер на 127.0.0.1 остаётся рабочим")
        // Перед правилом direct — его копия только для раздачи (свой ruleTag: Xray не
        // принимает повторов); block и proxy — общие.
        val r = rules(p)
        val net = r.indexOfFirst { it["ruleTag"].text == "dppass:share:net" }
        assertEquals(listOf("dppass:share-0"), r[net]["inboundTag"].items.map { it.text })
        assertEquals(XrayBackend.TAG_DIRECT_SHARE, r[net]["outboundTag"].text)
        assertEquals("net", r[net + 1]["ruleTag"].text)
        assertEquals(r[net]["domain"], r[net + 1]["domain"])
        assertNull(r[net + 1]["inboundTag"])
        assertEquals("direct", r[net + 1]["outboundTag"].text)
        assertEquals(ruleTags(p).size, ruleTags(p).toSet().size, "ruleTag не повторяются")
        assertEquals(1, r.count { it["ruleTag"].text == "ads" })
        assertEquals(1, r.count { it["ruleTag"].text == "far" })
        // Действие по умолчанию direct: раздаче — последним правилом свой исходящий.
        val last = r.last()
        assertEquals("dppass:share-default", last["ruleTag"].text)
        assertEquals(XrayBackend.TAG_DIRECT_SHARE, last["outboundTag"].text)
        // Без раздачи — ни исходящего, ни копий правил.
        val plain = payload(gi)
        assertTrue(plain["outbounds"].items.none { it["tag"].text == XrayBackend.TAG_DIRECT_SHARE })
        assertEquals(1, rules(plain).count { it["ruleTag"].text == "net" })
        assertTrue(ruleTags(plain).none { it == "dppass:share-default" })
        // По умолчанию proxy: правила для раздачи в конце нет — её клиентов ведёт первый исходящий.
        val viaProxy = ir(routing = """{"rules": [{"id": "net", "action": "direct", "domain": ["net.example.com"]}]}""")
        val pp = Json.parse(
            XrayCompiler().compile(viaProxy, CompilePlan(viaProxy.profiles[0].id, true, share)).valueOrNull()!!.payloadForEngine(),
        ) as JsonObject
        assertTrue(ruleTags(pp).none { it == "dppass:share-default" })
        assertEquals("proxy", pp["outbounds"].items.first()["tag"].text)
    }

    @Test
    fun automaticDomesticAddsCheckedRuRulesAfterUserRules() {
        // D-45: отечественное — напрямую, ПОСЛЕ правил пользователя, и
        // geosite/geoip — отдельными правилами (в одном Xray соединил бы их И).
        val routing = """{"rules": [{"id": "net", "action": "proxy", "domain": ["net.example.com"]}], "automatic_domestic": true}"""
        val gi = ir(routing = routing)
        // Коды ru сверяются с набором (D-27): нет в наборе — отказ с путём.
        val noRu = GeodataManifest("v0.0.0-20260101000000-0123456789ab", "0123456789ab", "2026-01", emptyList(), emptySet(), emptyMap())
        assertTrue(
            errors(XrayCompiler(geodata = GeodataCodes.Installed(noRu)).compile(gi, CompilePlan(gi.profiles[0].id, true)))
                .all { it.first == DiagCode.GEO_CODE_UNKNOWN },
            "кодов ru нет в наборе — GEO_CODE_UNKNOWN",
        )
        val withRu = GeodataManifest(
            "v0.0.0-20260101000000-0123456789ab",
            "0123456789ab",
            "2026-01",
            emptyList(),
            setOf("ru"),
            mapOf("category-ru" to emptyList()),
        )
        val p = Json.parse(
            XrayCompiler(geodata = GeodataCodes.Installed(withRu)).compile(gi, CompilePlan(gi.profiles[0].id, true)).valueOrNull()!!.payloadForEngine(),
        ) as JsonObject
        val tags = ruleTags(p)
        assertTrue(tags.indexOf("net") < tags.indexOf("dppass:auto-domestic-site"), "автосплит — после правил пользователя")
        assertEquals(listOf("dppass:auto-domestic-site", "dppass:auto-domestic-ip"), tags.filter { it.startsWith("dppass:auto-domestic") })
        val site = rules(p).single { it["ruleTag"].text == "dppass:auto-domestic-site" }
        val ip = rules(p).single { it["ruleTag"].text == "dppass:auto-domestic-ip" }
        assertEquals(listOf("geosite:category-ru"), site["domain"].items.map { it.text })
        assertNull(site["ip"], "site-правило без geoip: иначе Xray соединил бы через И (D-31)")
        assertEquals(listOf("geoip:ru"), ip["ip"].items.map { it.text })
        assertEquals("direct", site["outboundTag"].text)
        assertEquals("direct", ip["outboundTag"].text)
    }

    @Test
    fun serverNameIsLeftToTheSystemResolver() {
        // D-29: имя сервера ядро отдаёт системному dialer — система резолвит его вне
        // туннеля (пакет DPpass вне туннеля), а не DNS ядра, чьи серверы сами могут идти
        // через proxy. Поэтому у proxy нет sockopt: ни domainStrategy, ни dialerProxy.
        val multi = corpus("valid-multi.json")
        val byName = mutableListOf<String>()
        for (i in multi.profiles.indices) {
            val profile = multi.profiles[i]
            val proxy = outbound(payload(multi, profile = i), "proxy")
            assertEquals(profile.endpoint.host.toString(), proxy["settings"]["address"].text, profile.id.value)
            assertTrue(proxy["streamSettings"]["sockopt"] == null, "${profile.id}: sockopt у proxy (D-29)")
            if (profile.endpoint.host is Host.Domain) byName += profile.id.value
        }
        assertEquals(listOf("xhttp-cdn", "domestic-relay"), byName, "в корпусе есть серверы по имени")
    }

    @Test
    fun everyCorpusProfileCompiles() {
        val multi = corpus("valid-multi.json")
        for (i in multi.profiles.indices) {
            val r = compile(multi, profile = i)
            assertTrue(r.isSuccess && r.diagnostics.isEmpty(), "${multi.profiles[i].id}: ${r.diagnostics.map { it.render() }}")
        }
    }

    /** Формат 3 (D-107): параметры QUIC и перескок портов — в finalmask Xray, скорость Brutal — в битах. */
    @Test
    fun formatV3Hysteria2QuicAndHopReachFinalmask() {
        val v3 = corpus("valid-format-v3.json")
        val fm = outbound(payload(v3, profile = 0), "proxy")["streamSettings"]["finalmask"]
        val q = fm["quicParams"]
        assertEquals("brutal", q["congestion"].text)
        assertEquals("aggressive", q["bbrProfile"].text)
        assertEquals((13_107_200L * 8).toString(), q["brutalUp"].text, "ядро делит на 8: в IR — байт в секунду")
        assertEquals((6_553_600L * 8).toString(), q["brutalDown"].text)
        assertEquals(30, q["maxIdleTimeout"].int)
        assertEquals(10, q["keepAlivePeriod"].int)
        assertEquals(Json.bool(true), q["disablePathMTUDiscovery"])
        assertEquals(null, q["disableGSO"], "по умолчанию ядра — поля нет")
        val masks = (fm["udp"] as JsonArray).items.map { it as JsonObject }
        assertEquals(listOf("salamander", "udphop"), masks.map { (it["type"] as JsonString).value })
        val hop = masks[1]["settings"]
        assertEquals("intervalRemote,perConnRemote", hop["mode"].text)
        assertEquals("20000-20010,8443", hop["remotePorts"].text)
        assertEquals("10-30", hop["interval"].text)
        val force = outbound(payload(v3, profile = 1), "proxy")["streamSettings"]["finalmask"]
        assertEquals("force-brutal", force["quicParams"]["congestion"].text)
        assertEquals(null, force["udp"])
    }

    /** Формат 2 (D-37): отпечатки, настройки XHTTP прямо в xhttpSettings (не через extra), перегрузка Hysteria2. */
    @Test
    fun formatV2FieldsReachXray() {
        val v2 = corpus("valid-format-v2.json")
        fun proxy(id: String) = outbound(payload(v2, profile = v2.profiles.indexOfFirst { it.id.value == id }), "proxy")
        assertEquals("qq", proxy("reality-qq")["streamSettings"]["realitySettings"]["fingerprint"].text)
        assertEquals("edge", proxy("ws-edge")["streamSettings"]["tlsSettings"]["fingerprint"].text)

        val xhttp = proxy("xhttp-extra")["streamSettings"]["xhttpSettings"]
        assertEquals(null, xhttp["extra"], "extra заменил бы настройку целиком")
        assertEquals("100-1000", xhttp["xPaddingBytes"].text)
        assertEquals("1000000", xhttp["scMaxEachPostBytes"].text)
        assertEquals(Json.bool(true), xhttp["noGRPCHeader"])
        assertEquals("16-32", xhttp["xmux"]["maxConcurrency"].text)
        assertEquals(null, xhttp["xmux"]["maxConnections"])
        assertEquals(30, xhttp["xmux"]["hKeepAlivePeriod"].int)

        val hy2 = proxy("hy2-bbr")["streamSettings"]
        assertEquals("bbr", hy2["finalmask"]["quicParams"]["congestion"].text)
        assertEquals(null, hy2["finalmask"]["udp"], "без obfs — без Salamander")
        // Без congestion и obfs finalmask не пишется вовсе.
        val plain = ir(
            profile = """{"id": "h", "name": "H", "server": "192.0.2.30", "port": 8443, "protocol": {"type": "hysteria2", "password": "test-password-2"},
              "transport": {"type": "native"}, "security": {"type": "tls", "server_name": "hy2.example.com"}}""",
        )
        assertEquals(null, outbound(payload(plain), "proxy")["streamSettings"]["finalmask"])
    }

    @Test
    fun clientHelloSplitDialsTheServerThroughAFragmentingDirectOutbound() {
        // D-68: TLS и REALITY поверх TCP — через `freedom` с `fragment` (`sockopt.dialerProxy`).
        val multi = corpus("valid-multi.json")
        for ((i, p) in multi.profiles.withIndex()) {
            val r = XrayCompiler().compile(multi, CompilePlan(p.id, true, splitClientHello = true))
            val doc = Json.parse(r.valueOrNull()!!.payloadForEngine()) as JsonObject
            val dialer = outbound(doc, "proxy")["streamSettings"]?.let { (it as JsonObject)["sockopt"] }?.let { it["dialerProxy"].text }
            val splits = doc["outbounds"].items.filter { it["tag"].text == XrayBackend.TAG_SPLIT }
            val tcpTls = p.protocol !is ProtocolSpec.Hysteria2 && p.security !is SecuritySpec.None
            if (tcpTls) {
                assertEquals(XrayBackend.TAG_SPLIT, dialer, p.id.value)
                val fragment = splits.single()["settings"]["fragment"]
                assertEquals("freedom", splits.single()["protocol"].text)
                assertEquals("tlshello", fragment["packets"].text)
                assertTrue(fragment["interval"].text.substringAfter('-').toInt() > 0, "пауза — каждая запись отдельным сегментом TCP")
                assertTrue(r.diagnostics.none { it.code == DiagCode.CLIENT_HELLO_SPLIT_NOT_APPLIED }, p.id.value)
            } else {
                // QUIC (Hysteria2) или без TLS: разбивать нечего — сказано, а не молча (D-05).
                assertNull(dialer, p.id.value)
                assertTrue(splits.isEmpty(), p.id.value)
                assertEquals("$.profiles[$i]", r.diagnostics.single { it.code == DiagCode.CLIENT_HELLO_SPLIT_NOT_APPLIED }.path)
            }
        }
        // Без выбора пользователя — как раньше: ни выхода, ни dialerProxy.
        val plain = payload(multi)
        assertTrue(plain["outbounds"].items.none { it["tag"].text == XrayBackend.TAG_SPLIT })
        assertNull((outbound(plain, "proxy")["streamSettings"] as JsonObject)["sockopt"])
    }

    @Test
    fun experimentDialsTheServerThroughATaggedPlainDirectOutboundOnlyWhenAsked() {
        // D-116: приём эксперимента — только в плане попытки замера; мост узнаёт исходящий по тегу.
        val multi = corpus("valid-multi.json")
        for ((i, p) in multi.profiles.withIndex()) {
            for (trick in listOf(DesyncTrick.Disorder, DesyncTrick.Fake(5))) {
                val r = XrayCompiler().compile(multi, CompilePlan(p.id, false, desync = trick))
                val doc = Json.parse(r.valueOrNull()!!.payloadForEngine()) as JsonObject
                val dialer = outbound(doc, "proxy")["streamSettings"]?.let { (it as JsonObject)["sockopt"] }?.let { it["dialerProxy"].text }
                val exp = doc["outbounds"].items.filter { it["tag"].text.startsWith(XrayBackend.TAG_EXPERIMENT_PREFIX) }
                val tcpTls = p.protocol !is ProtocolSpec.Hysteria2 && p.security !is SecuritySpec.None
                if (tcpTls) {
                    val tag = "dppass:exp-" + if (trick is DesyncTrick.Fake) "fake-5" else "disorder"
                    assertEquals(tag, dialer, p.id.value)
                    assertEquals(tag, exp.single()["tag"].text)
                    assertEquals("freedom", exp.single()["protocol"].text)
                    // Разбивки у выхода эксперимента нет: она порезала бы первую запись, и имени в ней мост не нашёл бы.
                    assertNull((exp.single() as JsonObject)["settings"])
                } else {
                    assertNull(dialer, p.id.value)
                    assertTrue(exp.isEmpty(), p.id.value)
                    assertEquals("$.profiles[$i]", r.diagnostics.single { it.code == DiagCode.CLIENT_HELLO_SPLIT_NOT_APPLIED }.path)
                }
            }
        }
        // Обычный план — ни выхода эксперимента, ни dialerProxy (D-116: только замер).
        val plain = payload(multi)
        assertTrue(plain["outbounds"].items.none { it["tag"].text.startsWith(XrayBackend.TAG_EXPERIMENT_PREFIX) })
        // Эксперимент и разбиение D-68 — разные варианты замера: вместе — отказ, а не одно молча.
        val both = XrayCompiler().compile(multi, CompilePlan(multi.profiles.first().id, false, splitClientHello = true, desync = DesyncTrick.Disorder))
        assertTrue(both is Outcome.Failure)
        assertFailsWith<IllegalArgumentException> { DesyncTrick.Fake(0) }
        assertFailsWith<IllegalArgumentException> { DesyncTrick.Fake(65) }
    }

    @Test
    fun adultFilterPrecedesSplitAndDocumentInBothModes() {
        val doc = ir(routing = """{"rules":[{"id":"direct","action":"direct","domain_suffix":["example.com"]}]}""")
        val sites = SplitSites.parse("example.com").valueOrNull()!!
        val plan = CompilePlan(doc.profiles.single().id, withTun = true, splitSites = sites)
        val server = DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)
        val local = ServerlessPlan(DnsPolicy(listOf(server), "local", leakProtection = false), sites, splitRest = false)
        var enabled = true
        val compiler = XrayCompiler(blockAdult = { enabled })
        val tag = "dppass:adult"
        for (result in listOf(compiler.compile(doc, plan), compiler.compileServerless(local))) {
            val p = Json.parse(result.valueOrNull()!!.payloadForEngine()) as JsonObject
            val tags = ruleTags(p)
            val index = tags.indexOf(tag)
            assertTrue(tags.indexOf("dppass:dns-hijack") in 0 until index)
            assertTrue(index < tags.indexOf(XrayBackend.RULE_SPLIT_QUIC))
            if ("direct" in tags) assertTrue(index < tags.indexOf("direct"))
            val rule = rules(p).single { it["ruleTag"].text == tag }
            assertEquals(listOf("geosite:category-porn"), rule["domain"].items.map { it.text })
            assertEquals(XrayBackend.TAG_BLOCK, rule["outboundTag"].text)
            assertEquals("blackhole", outbound(p, XrayBackend.TAG_BLOCK)["protocol"].text)
        }
        enabled = false
        assertEquals(XrayCompiler().compile(doc, plan).valueOrNull()!!.checksum, compiler.compile(doc, plan).valueOrNull()!!.checksum)
        assertFalse(tag in compiler.compileServerless(local).valueOrNull()!!.payloadForEngine())
        val missing = XrayCompiler(geodata = GeodataCodes.Missing("test"), blockAdult = { true })
        assertTrue(errors(missing.compile(doc, plan)).any { it.first == DiagCode.GEODATA_UNAVAILABLE })
    }

    @Test
    fun splitSitesGoDirectThroughFragmentAndQuicIsBlocked() {
        // D-72: список телефона — после служебных правил и раньше правил документа; TCP —
        // на прямой выход с fragment, UDP 443 — закрыт; только вход TUN.
        val routing = """{"default": "proxy", "rules": [{"id": "doc-proxy", "action": "proxy", "domain_suffix": ["example.com"]}]}"""
        val doc = ir(routing = routing)
        val sites = SplitSites.parse("example.com\ngeosite:example-a").valueOrNull()!!
        val r = XrayCompiler().compile(doc, CompilePlan(doc.profiles[0].id, withTun = true, splitSites = sites))
        val p = Json.parse(r.valueOrNull()!!.payloadForEngine()) as JsonObject
        val rules = p["routing"]["rules"].items
        val tags = rules.map { it["ruleTag"].text }
        val quic = tags.indexOf(XrayBackend.RULE_SPLIT_QUIC)
        val tcp = tags.indexOf(XrayBackend.RULE_SPLIT_SITES)
        assertTrue(quic >= 0 && tcp == quic + 1, "$tags")
        assertTrue(tags.indexOf("doc-proxy") > tcp, "список сильнее документа: $tags")
        assertTrue(tags.take(quic).all { it.startsWith(XrayBackend.SYSTEM_PREFIX) }, "до списка — только служебные правила (DNS, T4): $tags")
        val names = listOf("domain:example.com", "geosite:example-a")
        with(rules[quic]) {
            assertEquals(names, this["domain"].items.map { it.text })
            assertEquals("udp", this["network"].text)
            assertEquals("443", this["port"].text)
            assertEquals(XrayBackend.TAG_BLOCK, this["outboundTag"].text)
            assertEquals(listOf(XrayBackend.TAG_TUN_IN), this["inboundTag"].items.map { it.text })
        }
        with(rules[tcp]) {
            assertEquals(names, this["domain"].items.map { it.text })
            assertEquals("tcp", this["network"].text)
            assertEquals(XrayBackend.TAG_DIRECT_SPLIT, this["outboundTag"].text)
            assertEquals(listOf(XrayBackend.TAG_TUN_IN), this["inboundTag"].items.map { it.text })
        }
        val out = outbound(p, XrayBackend.TAG_DIRECT_SPLIT)
        assertEquals("freedom", out["protocol"].text)
        assertEquals("tlshello", out["settings"]["fragment"]["packets"].text)
        // Резолв имени — как у direct (DnsPolicy, без отката к системе, T4).
        assertEquals(outbound(p, XrayBackend.TAG_DIRECT)["streamSettings"], out["streamSettings"])
        assertTrue(r.diagnostics.none { it.isError })

        // Без списка — как раньше: ни правил, ни выхода.
        val plain = payload(doc)
        assertTrue(plain["routing"]["rules"].items.none { it["ruleTag"].text.startsWith("${XrayBackend.SYSTEM_PREFIX}split") })
        assertTrue(plain["outbounds"].items.none { it["tag"].text == XrayBackend.TAG_DIRECT_SPLIT })

        // Список geosite — против набора геоданных (D-27): нет такого — отказ с путём настройки.
        val set = GeodataManifest(
            "v0.0.0-20260101000000-0123456789ab", "0123456789ab", "2026-01", emptyList(), emptySet(),
            mapOf("example-a" to emptyList()),
        )
        val compiler = XrayCompiler(geodata = GeodataCodes.Installed(set))
        assertTrue(compiler.checkSplitSites(sites).isEmpty())
        val unknown = SplitSites.parse("geosite:example-z").valueOrNull()!!
        assertEquals(
            listOf(DiagCode.GEO_CODE_UNKNOWN to "${SplitSites.PATH}.geosite"),
            compiler.checkSplitSites(unknown).map { it.code to it.path },
        )
        val rejected = compiler.compile(doc, CompilePlan(doc.profiles[0].id, withTun = true, splitSites = unknown))
        assertEquals(DiagCode.GEO_CODE_UNKNOWN, rejected.errors.single().code)
    }

    @Test
    fun ownListGeoCodesAreCheckedAgainstTheSet() {
        // Свои списки (D-93): код geosite/geoip, которого нет в наборе, — находка до сохранения, с путём списка.
        val set = GeodataManifest(
            "v0.0.0-20260101000000-0123456789ab", "0123456789ab", "2026-01", emptyList(), setOf("ru"),
            mapOf("example-a" to emptyList()),
        )
        val compiler = XrayCompiler(geodata = GeodataCodes.Installed(set))
        assertTrue(compiler.checkGeoCodes(listOf("example-a"), listOf("ru"), "policy.lists.direct").isEmpty())
        assertEquals(
            listOf(DiagCode.GEO_CODE_UNKNOWN to "policy.lists.proxy.geoip", DiagCode.GEO_CODE_UNKNOWN to "policy.lists.proxy.geosite"),
            compiler.checkGeoCodes(listOf("example-z"), listOf("zz"), "policy.lists.proxy").map { it.code to it.path },
        )
        // На хосте без набора — не сверяется.
        assertTrue(XrayCompiler(geodata = GeodataCodes.Unchecked).checkGeoCodes(listOf("example-z"), emptyList(), "p").isEmpty())
    }

    @Test
    fun serverlessDialsOnlyDirectOutbounds() {
        // D-73: исходящего к серверу нет; `proxy` — прямой с разбиением (по нему — счётчики моста и проба).
        val sites = SplitSites.parse("example.com\ngeosite:example-a").valueOrNull()!!
        val dohServer = DnsServer("serverless", DnsTransport.Https("https://192.0.2.53/dns-query"), DnsRoute.DIRECT)
        val doh = DnsPolicy(listOf(dohServer), "serverless", leakProtection = false)
        fun compileServerless(plan: ServerlessPlan): JsonObject {
            val r = XrayCompiler().compileServerless(plan)
            assertTrue(r.diagnostics.none { it.isError }, "${r.diagnostics}")
            assertEquals(ServerlessPlan.PROFILE_ID, r.valueOrNull()!!.profileId)
            return Json.parse(r.valueOrNull()!!.payloadForEngine()) as JsonObject
        }
        val p = compileServerless(ServerlessPlan(doh, sites, splitRest = false))
        val tags = p["outbounds"].items.map { it["tag"].text }
        assertEquals(
            listOf(XrayBackend.TAG_DIRECT, XrayBackend.TAG_PROXY, XrayBackend.TAG_BLOCK, XrayBackend.TAG_DNS_OUT),
            tags,
            "остальное — напрямую: direct первым",
        )
        val proxy = outbound(p, XrayBackend.TAG_PROXY)
        assertEquals("freedom", proxy["protocol"].text)
        assertEquals("tlshello", proxy["settings"]["fragment"]["packets"].text)
        assertEquals(outbound(p, XrayBackend.TAG_DIRECT)["streamSettings"], proxy["streamSettings"])
        assertTrue(p["outbounds"].items.none { it["protocol"].text !in setOf("freedom", "blackhole", "dns") }, "к серверу — ни одного исходящего")

        val rules = rules(p)
        val quic = rules.single { it["ruleTag"].text == XrayBackend.RULE_SPLIT_QUIC }
        val tcp = rules.single { it["ruleTag"].text == XrayBackend.RULE_SPLIT_SITES }
        assertEquals(XrayBackend.TAG_BLOCK, quic["outboundTag"].text)
        assertEquals(XrayBackend.TAG_PROXY, tcp["outboundTag"].text, "сайты списка — на прямой с разбиением")
        assertTrue(rules.none { it["outboundTag"].text == XrayBackend.TAG_DIRECT_SPLIT })
        assertEquals(listOf(XrayBackend.TAG_TUN_IN), p["inbounds"].items.map { it["tag"].text })
        // DoH — напрямую, мимо диспетчера (`https+local`), и только он.
        assertEquals(listOf("https+local://192.0.2.53/dns-query"), p["dns"]["servers"].items.map { it["address"].text })

        // «Остальные сайты — с разбиением»: первым — proxy; системный DNS — `localhost`.
        val system = DnsPolicy(listOf(DnsServer("serverless", DnsTransport.System, DnsRoute.DIRECT)), "serverless", leakProtection = false)
        val all = compileServerless(ServerlessPlan(system, SplitSites.NONE, splitRest = true))
        assertEquals(XrayBackend.TAG_PROXY, all["outbounds"].items.first()["tag"].text)
        assertTrue(ruleTags(all).none { it.startsWith("${XrayBackend.SYSTEM_PREFIX}split") }, "без списка — правил списка нет")
        assertEquals(listOf("localhost"), all["dns"]["servers"].items.map { it["address"].text })

        // DNS через туннель без сервера вести некуда — отказ с путём, а не молча напрямую (D-05).
        val tunnel = DnsPolicy(listOf(DnsServer("remote", DnsTransport.Https("https://192.0.2.53/dns-query"), DnsRoute.TUNNEL)), "remote")
        assertEquals(
            listOf(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED to "$.dns.servers[0]"),
            errors(XrayCompiler().compileServerless(ServerlessPlan(tunnel, sites, splitRest = false))),
        )
        // geosite списка — против набора (D-27), как с сервером.
        val set = GeodataManifest("v0.0.0-20260101000000-0123456789ab", "0123456789ab", "2026-01", emptyList(), emptySet(), emptyMap())
        val unknown = XrayCompiler(geodata = GeodataCodes.Installed(set)).compileServerless(ServerlessPlan(doh, sites, splitRest = false))
        assertEquals(DiagCode.GEO_CODE_UNKNOWN, unknown.errors.single().code)
    }

    @Test
    fun localVpnDesyncUsesDirectFreedomWithProtectedSocketTagWithoutRemoteServer() {
        val dns = DnsPolicy(
            listOf(DnsServer("local", DnsTransport.Https("https://192.0.2.53/dns-query"), DnsRoute.DIRECT)),
            "local",
            leakProtection = false,
        )
        val normal = XrayCompiler().compileServerless(ServerlessPlan(dns, SplitSites.NONE, splitRest = true))
        val local = XrayCompiler().compileServerless(
            ServerlessPlan(dns, SplitSites.NONE, splitRest = true, desync = DesyncTrick.Fake(3)),
        )
        assertTrue(local.diagnostics.none { it.isError }, "${local.diagnostics}")
        val normalDoc = Json.parse(normal.valueOrNull()!!.payloadForEngine()) as JsonObject
        val doc = Json.parse(local.valueOrNull()!!.payloadForEngine()) as JsonObject
        val tags = doc["outbounds"].items.map { it["tag"].text }
        assertEquals(
            listOf(
                XrayBackend.TAG_PROXY, XrayBackend.TAG_DIRECT, "dppass:exp-fake-3",
                XrayBackend.TAG_BLOCK, XrayBackend.TAG_DNS_OUT,
            ),
            tags.take(5),
            "existing primary routing order must not change",
        )
        val probeTags = Zapret2ProbeCatalog.allProbeStrategies.mapNotNull(Zapret2ProbeCatalog::tag)
        assertEquals(probeTags.toSet(), tags.toSet().intersect(probeTags.toSet()))
        assertEquals(tags.size, tags.toSet().size, "duplicate Xray outbound tags")
        assertEquals(
            5 + (probeTags.size - 1) + probeTags.size * 2, tags.size,
            "live and diagnostic adapters are distinct; regular and IPv4-only probes stay private",
        )
        for (strategy in Zapret2ProbeCatalog.allProbeStrategies.filter { it != "plain" }) {
            val testTag = Zapret2ProbeCatalog.tag(strategy)!!
            val experimentTag = Zapret2ProbeCatalog.diagnosticDialerTag(strategy)!!
            assertTrue(experimentTag in tags)
            assertTrue(experimentTag != Zapret2ProbeCatalog.experimentTag(strategy))
            assertEquals(
                experimentTag,
                outbound(doc, testTag)["streamSettings"]["sockopt"]["dialerProxy"].text,
                "test must use the real protected strategy dialer",
            )
            assertEquals(
                outbound(doc, XrayBackend.TAG_DIRECT)["streamSettings"]["sockopt"]["domainStrategy"],
                outbound(doc, testTag)["streamSettings"]["sockopt"]["domainStrategy"],
                "all regular strategies must use the same DNS policy",
            )
            assertEquals(
                "ForceIPv4",
                outbound(doc, testTag + "-ipv4")["streamSettings"]["sockopt"]["domainStrategy"].text,
                "only the optional private test control may force IPv4",
            )
            if (strategy != "plain") {
                assertEquals(
                    experimentTag,
                    outbound(doc, testTag + "-ipv4")["streamSettings"]["sockopt"]["dialerProxy"].text,
                    "IPv4 control must use the same real protected strategy",
                )
            }
        }
        assertTrue(
            rules(doc).none {
                it["outboundTag"].text in probeTags ||
                    it["outboundTag"].text in probeTags.map { tag -> tag + "-ipv4" } ||
                    it["outboundTag"].text.startsWith("dppass:diag-exp-")
            },
            "private regular/IPv4 test outbounds must never become a routing default",
        )
        assertEquals("freedom", outbound(doc, XrayBackend.TAG_PROXY)["protocol"].text)
        assertEquals(
            "dppass:exp-fake-3",
            outbound(doc, XrayBackend.TAG_PROXY)["streamSettings"]["sockopt"]["dialerProxy"].text,
        )
        assertEquals(
            outbound(normalDoc, XrayBackend.TAG_DIRECT)["streamSettings"]["sockopt"]["domainStrategy"],
            outbound(doc, XrayBackend.TAG_PROXY)["streamSettings"]["sockopt"]["domainStrategy"],
            "DNS protection preserved under the local dialer",
        )
        assertTrue(doc["outbounds"].items.none { it["protocol"].text !in setOf("freedom", "blackhole", "dns") })
    }

    @Test
    fun localZapret2HostlistKeepsQuicOnLocalFakeDialer() {
        val dns = DnsPolicy(
            listOf(DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)),
            "local", leakProtection = false,
        )
        val sites = SplitSites.parse("example.org").valueOrNull()!!
        fun compiled(trick: DesyncTrick): JsonObject {
            val result = XrayCompiler().compileServerless(
                ServerlessPlan(dns, sites, splitRest = false, desync = trick),
            )
            assertTrue(result.diagnostics.none { it.isError }, "${result.diagnostics}")
            return Json.parse(result.valueOrNull()!!.payloadForEngine()) as JsonObject
        }
        val fake = compiled(DesyncTrick.Fake(3))
        val fakeQuic = rules(fake).single { it["ruleTag"].text == XrayBackend.RULE_SPLIT_QUIC }
        assertEquals(
            XrayBackend.TAG_PROXY, fakeQuic["outboundTag"].text,
            "Selected QUIC must reach local fake dialer, never a remote proxy",
        )
        assertEquals(
            "dppass:exp-fake-3",
            outbound(fake, XrayBackend.TAG_PROXY)["streamSettings"]["sockopt"]["dialerProxy"].text,
        )
        assertEquals(
            XrayBackend.TAG_DIRECT, fake["outbounds"].items.first()["tag"].text,
            "Outside the allowlist, traffic stays direct",
        )
        val disorder = compiled(DesyncTrick.Disorder)
        val disorderQuic = rules(disorder).single { it["ruleTag"].text == XrayBackend.RULE_SPLIT_QUIC }
        assertEquals(
            XrayBackend.TAG_DIRECT, disorderQuic["outboundTag"].text,
            "QUIC→TCP is off: a TCP-only strategy must not block HTTP/3",
        )
        val forced = XrayCompiler().compileServerless(
            ServerlessPlan(
                dns, sites, splitRest = false, desync = DesyncTrick.Disorder,
                forceQuicTcp = true,
            ),
        )
        assertTrue(forced.diagnostics.none { it.isError }, "${forced.diagnostics}")
        val forcedDoc = Json.parse(forced.valueOrNull()!!.payloadForEngine()) as JsonObject
        val forcedQuic = rules(forcedDoc).single { it["ruleTag"].text == XrayBackend.RULE_SPLIT_QUIC }
        assertEquals(
            XrayBackend.TAG_BLOCK, forcedQuic["outboundTag"].text,
            "Explicit QUIC→TCP on still blocks UDP 443",
        )
    }

    @Test
    fun localZapret2QuicFallbackBlocksUdp443BeforeHostRulesOnlyWhenEnabled() {
        val dns = DnsPolicy(
            listOf(DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)),
            "local", leakProtection = false,
        )
        val sites = SplitSites.parse("googlevideo.com\nyoutube.com").valueOrNull()!!
        fun doc(plan: ServerlessPlan): JsonObject {
            val result = XrayCompiler().compileServerless(plan)
            assertTrue(result.diagnostics.none { it.isError }, "${result.diagnostics}")
            return Json.parse(result.valueOrNull()!!.payloadForEngine()) as JsonObject
        }
        val enabled = doc(
            ServerlessPlan(
                dns, sites, splitRest = false,
                desync = DesyncTrick.Fake(3), forceQuicTcp = true,
            ),
        )
        val ordered = rules(enabled)
        val quicIndex = ordered.indexOfFirst { it["ruleTag"].text == "dppass:zapret2-quic-tcp" }
        val domainIndex = ordered.indexOfFirst { it["ruleTag"].text == XrayBackend.RULE_SPLIT_QUIC }
        assertTrue(quicIndex >= 0 && domainIndex > quicIndex, "force TCP must precede QUIC allowlist")
        val forced = ordered[quicIndex]
        assertEquals("443", forced["port"].text)
        assertEquals("udp", forced["network"].text)
        assertEquals(XrayBackend.TAG_BLOCK, forced["outboundTag"].text)
        assertEquals(listOf(XrayBackend.TAG_TUN_IN), forced["inboundTag"].items.map { it.text })
        assertNull((forced as JsonObject)["domain"], "works even if CDN domain cannot be sniffed")
        assertTrue(
            rules(
                doc(
                    ServerlessPlan(
                        dns, sites, splitRest = false,
                        desync = DesyncTrick.Fake(3),
                    ),
                ),
            ).none { it["ruleTag"].text == "dppass:zapret2-quic-tcp" },
        )
        assertTrue(
            rules(
                doc(
                    ServerlessPlan(
                        dns, SplitSites.NONE, splitRest = true,
                        desync = DesyncTrick.Split, forceQuicTcp = true,
                    ),
                ),
            ).any {
                it["ruleTag"].text == "dppass:zapret2-quic-tcp"
            },
            "empty hostlist still forces QUIC TCP fallback",
        )
        assertTrue(
            rules(
                doc(
                    ServerlessPlan(
                        dns, SplitSites.NONE, splitRest = true,
                        withTun = false, forceQuicTcp = true,
                    ),
                ),
            ).none { it["ruleTag"].text == "dppass:zapret2-quic-tcp" },
            "no TUN, no QUIC interception",
        )
        val split = doc(ServerlessPlan(dns, SplitSites.NONE, splitRest = true, desync = DesyncTrick.Split))
        assertEquals(
            "dppass:exp-split",
            outbound(split, XrayBackend.TAG_PROXY)["streamSettings"]["sockopt"]["dialerProxy"].text,
        )
    }

    @Test
    fun originalByeDpiUsesOnlyLoopbackSocksAndConfiguredDns() {
        val dns = DnsPolicy(
            listOf(DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)),
            "local", leakProtection = false,
        )
        val sites = SplitSites.parse("youtube.com").valueOrNull()!!
        val result = XrayCompiler().compileServerless(
            ServerlessPlan(
                dns, sites,
                splitRest = false, byeDpiPort = 41000, byeDpiToken = "a".repeat(48),
            ),
        )
        val doc = Json.parse(result.valueOrNull()!!.payloadForEngine()) as JsonObject
        val socks = outbound(doc, XrayBackend.TAG_PROXY)
        assertEquals("socks", socks["protocol"].text)
        assertEquals("127.0.0.1", socks["settings"]["address"].text)
        assertEquals(41000, socks["settings"]["port"].int)
        assertEquals("dppass", socks["settings"]["user"].text)
        assertEquals("a".repeat(48), socks["settings"]["pass"].text)
        assertTrue(socks["targetStrategy"].text.startsWith("Force"))
        assertTrue(doc["outbounds"].items.none { it["tag"].text.startsWith("dppass:exp-") })
        assertEquals(
            XrayBackend.TAG_PROXY,
            rules(doc).single { it["ruleTag"].text == XrayBackend.RULE_SPLIT_QUIC }["outboundTag"].text,
        )
        assertTrue(
            XrayCompiler().compileServerless(
                ServerlessPlan(
                    dns, sites,
                    splitRest = false, byeDpiPort = 1,
                ),
            ).diagnostics.any { it.isError },
        )
    }

    @Test
    fun autoForceTcpWithHostlistDoesNotBlockUnrelatedQuic() {
        val dns = DnsPolicy(
            listOf(DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)),
            "local", leakProtection = false,
        )
        val sites = SplitSites.parse("youtube.com").valueOrNull()!!
        val result = XrayCompiler().compileServerless(
            ServerlessPlan(
                dns, sites, splitRest = false,
                desync = DesyncTrick.Auto, forceQuicTcp = true,
            ),
        )
        val doc = Json.parse(result.valueOrNull()!!.payloadForEngine()) as JsonObject
        assertTrue(rules(doc).none { it["ruleTag"].text == "dppass:zapret2-quic-tcp" })
        assertEquals(
            XrayBackend.TAG_BLOCK,
            rules(doc).single { it["ruleTag"].text == XrayBackend.RULE_SPLIT_QUIC }["outboundTag"].text,
        )
    }

    @Test
    fun zapret2IpOnlyQuicDecoyRespectsForceTcpSwitch() {
        val dns = DnsPolicy(
            listOf(DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)),
            "local", leakProtection = false,
        )
        val sites = SplitSites.parse("googlevideo.com").valueOrNull()!!
        fun doc(forceTcp: Boolean, fallback: Boolean): JsonObject {
            val result = XrayCompiler().compileServerless(
                ServerlessPlan(
                    dns, sites, splitRest = false, desync = DesyncTrick.Fake(3),
                    forceQuicTcp = forceTcp, catchAllHttps = fallback,
                ),
            )
            assertTrue(result.diagnostics.none { it.isError }, "${result.diagnostics}")
            return Json.parse(result.valueOrNull()!!.payloadForEngine()) as JsonObject
        }
        val routed = rules(doc(forceTcp = false, fallback = true))
        val hostlist = routed.indexOfFirst { it["ruleTag"].text == XrayBackend.RULE_SPLIT_QUIC }
        val opaque = routed.indexOfFirst { it["ruleTag"].text == "dppass:zapret2-quic-unmatched" }
        assertTrue(opaque > hostlist, "QUIC IP fallback follows named CDN rule")
        assertEquals(XrayBackend.TAG_PROXY, routed[opaque]["outboundTag"].text)
        assertEquals("udp", routed[opaque]["network"].text)
        assertEquals("443", routed[opaque]["port"].text)
        assertNull((routed[opaque] as JsonObject)["domain"])
        assertTrue(
            rules(doc(forceTcp = true, fallback = true)).none {
                it["ruleTag"].text == "dppass:zapret2-quic-unmatched"
            },
            "explicit QUIC-to-TCP blocks UDP 443 instead",
        )
        assertTrue(
            rules(doc(forceTcp = false, fallback = false)).none {
                it["ruleTag"].text == "dppass:zapret2-quic-unmatched"
            },
            "strict domain mode must not match unlisted IPs",
        )
    }

    @Test
    fun zapret2OpaqueHttpsFallbackRoutesOnlyTcp443ToLocalDialer() {
        val dns = DnsPolicy(
            listOf(DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)),
            "local", leakProtection = false,
        )
        val sites = SplitSites.parse("youtube.com\ngooglevideo.com").valueOrNull()!!
        fun doc(catchAllHttps: Boolean, withTun: Boolean = true): JsonObject {
            val result = XrayCompiler().compileServerless(
                ServerlessPlan(
                    dns, sites, splitRest = false, withTun = withTun,
                    desync = DesyncTrick.SplitFirst, catchAllHttps = catchAllHttps,
                ),
            )
            assertTrue(result.diagnostics.none { it.isError }, "${result.diagnostics}")
            return Json.parse(result.valueOrNull()!!.payloadForEngine()) as JsonObject
        }
        val active = doc(true)
        val ordered = rules(active)
        val known = ordered.indexOfFirst { it["ruleTag"].text == XrayBackend.RULE_SPLIT_SITES }
        val opaque = ordered.indexOfFirst { it["ruleTag"].text == "dppass:zapret2-https-unmatched" }
        assertTrue(opaque > known, "known hostlist should be before fallback")
        assertEquals(XrayBackend.TAG_PROXY, ordered[opaque]["outboundTag"].text)
        assertEquals("tcp", ordered[opaque]["network"].text)
        assertEquals("443", ordered[opaque]["port"].text)
        assertEquals(listOf(XrayBackend.TAG_TUN_IN), ordered[opaque]["inboundTag"].items.map { it.text })
        assertNull((ordered[opaque] as JsonObject)["domain"], "fallback must include IP-only and ECH")
        assertEquals(
            "dppass:exp-split-1",
            outbound(active, XrayBackend.TAG_PROXY)["streamSettings"]["sockopt"]["dialerProxy"].text,
        )
        assertTrue(rules(doc(false)).none { it["ruleTag"].text == "dppass:zapret2-https-unmatched" })
        assertTrue(rules(doc(true, withTun = false)).none { it["ruleTag"].text == "dppass:zapret2-https-unmatched" })
    }

    @Test
    fun httpsConnectCompilesWithVerifiedTlsAndCredentials() {
        val profile = """
            {"id":"https-test","name":"HTTPS","server":"example.com","port":443,
             "protocol":{"type":"https-proxy","user":"synthetic-user","password":"synthetic-password"},
             "transport":{"type":"tcp"},"security":{"type":"tls","server_name":"example.com"}}
        """.trimIndent()
        val proxy = outbound(payload(ir(profile)), "proxy")
        assertEquals("http", proxy["protocol"].text)
        assertEquals("synthetic-user", proxy["settings"]["user"].text)
        assertEquals("tls", proxy["streamSettings"]["security"].text)
    }

    @Test
    fun wireGuardUsesBareIpLiteralsAndPreservesHostBitsAndDnsOrder() {
        val key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        val source = ir(
            """
                {"id":"wg-test","name":"WG","server":"2001:db8::1","port":51820,
                 "protocol":{"type":"wireguard","private_key":"$key","public_key":"$key",
                    "addresses":["[2001:db8::2]/64","10.8.0.2"],"allowed_ips":["[::]/0","0.0.0.0/0"],
                    "remote_dns":["[2001:db8::3]","10.8.0.1"]},
                 "transport":{"type":"native"},"security":{"type":"none"}}
            """.trimIndent(),
        )
        val settings = outbound(payload(source), "proxy")["settings"]
        val peer = settings["peers"].items.single()
        assertEquals("[2001:db8::1]:51820", peer["endpoint"].text)
        assertEquals(listOf("2001:db8::2/64", "10.8.0.2"), settings["address"].items.map { it.text })
        assertEquals(listOf("::/0", "0.0.0.0/0"), peer["allowedIPs"].items.map { it.text })
        assertEquals(listOf("2001:db8::3", "10.8.0.1"), settings["remoteDNS"].items.map { it.text })
        val p = source.profiles.single()
        val wg = p.protocol as ProtocolSpec.WireGuard
        val invalid = p.copy(protocol = wg.copy(remoteDns = listOf("example.com")))
        assertIs<Outcome.Failure>(compile(source.copy(profiles = listOf(invalid))))
    }

    @Test
    fun wireGuardUsesUserspaceAndNativeEncryption() {
        val key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
        val profile = """
            {"id":"wg-test","name":"WG","server":"example.com","port":51820,
             "protocol":{"type":"wireguard","private_key":"$key","public_key":"$key",
                         "addresses":["10.8.0.2/32"],"allowed_ips":["0.0.0.0/0"],"keepalive":25},
             "transport":{"type":"native"},"security":{"type":"none"}}
        """.trimIndent()
        val proxy = outbound(payload(ir(profile)), "proxy")
        assertEquals("wireguard", proxy["protocol"].text)
        assertEquals("example.com:51820", proxy["settings"]["peers"].items.single()["endpoint"].text)
        assertEquals(JsonBool(true), proxy["settings"]["noKernelTun"])
    }
}

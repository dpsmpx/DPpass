package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.BbrProfile
import com.dpsmpx.dppass.config.ConfigValidator
import com.dpsmpx.dppass.config.CountRange
import com.dpsmpx.dppass.config.HopMode
import com.dpsmpx.dppass.config.Hysteria2Congestion
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.ShadowsocksMethod
import com.dpsmpx.dppass.config.TlsFingerprint
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.config.VlessFlow
import com.dpsmpx.dppass.config.XHttpExtra
import com.dpsmpx.dppass.config.XHttpMode
import com.dpsmpx.dppass.config.Xmux
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.PortRange
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.lang.reflect.Modifier
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.fail

private const val KEY = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
private const val UUID1 = "00000000-0000-4000-8000-000000000011"

class ShareLinkParserTest {
    @Test
    fun externalProxyUrisSupportOptionalAuthenticationWithoutChangingTheScheme() {
        val socks = ShareLinkParser.parse("socks5://test%3Auser:test%40password@[2001:db8::5]:1080", "s").valueOrNull()!!
        val account = assertIs<ProtocolSpec.PlainProxy>(socks.protocol)
        assertEquals("socks5", account.variant.wire)
        assertEquals(Secret("test:user"), account.user)
        assertEquals(Secret("test@password"), account.password)
        assertEquals(SecuritySpec.None, socks.security)
        val http = ShareLinkParser.parse("http-proxy://192.0.2.17:8080", "s").valueOrNull()!!
        assertNull(assertIs<ProtocolSpec.PlainProxy>(http.protocol).user)
        assertIs<Outcome.Failure>(ShareLinkParser.parse("http-proxy://test-user@192.0.2.17:8080", "s"))
        assertIs<Outcome.Failure>(ShareLinkParser.parse("socks5://192.0.2.17:1080?security=tls", "s"))
        assertIs<Outcome.Failure>(ShareLinkParser.parse("socks5://${"é".repeat(128)}:test-password@192.0.2.17:1080", "s"))
    }

    @Test
    fun upstreamHysteria2BackendIsExplicit() {
        val link = "hy2://test-password@[2001:db8::5]:443?sni=hysteria.example.test"
        val default = ShareLinkParser.parse(link, "s").valueOrNull()!!
        assertEquals("xray", assertIs<ProtocolSpec.Hysteria2>(default.protocol).backend.wire)
        val upstream = ShareLinkParser.parse("$link&dppass_backend=upstream", "s").valueOrNull()!!
        assertEquals("upstream", assertIs<ProtocolSpec.Hysteria2>(upstream.protocol).backend.wire)
        assertTrue(ConfigValidator.validateProfile(upstream, "p").none { it.isError })
        assertIs<Outcome.Failure>(ShareLinkParser.parse("$link&dppass_backend=other", "s"))
        val masked = ShareLinkParser.parse("$link&dppass_backend=upstream&obfs=salamander&obfs-password=test-mask", "s")
        val diagnostics = ConfigValidator.validateProfile(masked.valueOrNull()!!, "p")
        assertTrue(diagnostics.any { it.isError && it.path == "p.protocol.obfs_password" })
    }

    @Test
    fun percentDecodingKeepsSupplementaryUnicodeAndDiagnosticsOmitValues() {
        assertEquals("🇩🇪 Germany 👩\u200d💻", ShareLinkParser.percentDecode("🇩🇪%20Germany%20👩\u200d💻"))
        val value = "private-value" + "%0A" + "forged".repeat(1000)
        val failure = ShareLinkParser.parse("vless://$UUID1@203.0.113.1:443?type=$value", "s")
        val text = failure.diagnostics.joinToString { it.toString() }
        assertFalse("private-value" in text)
        assertFalse("forged" in text)
    }

    @Test
    fun realityVisionLink() {
        val link = "vless://$UUID1@203.0.113.11:443?type=tcp&security=reality&sni=www.example.com&pbk=$KEY&sid=01234567" +
            "&fp=firefox&flow=xtls-rprx-vision&encryption=none#Reality%20NL"
        val p = ShareLinkParser.parse(link, "s").valueOrNull()!!
        assertEquals("Reality NL", p.name)
        assertEquals(VlessFlow.VISION, (p.protocol as ProtocolSpec.Vless).flow)
        val sec = p.security as SecuritySpec.Reality
        assertEquals("www.example.com", sec.serverName)
        assertEquals(KEY, sec.publicKey)
        assertTrue(p.id.value.startsWith("s."))
    }

    @Test
    fun explicitVisionUdp443FromVlessLink() {
        val link = "vless://00000000-0000-4000-8000-000000000011@192.0.2.1:443?security=tls&sni=example.com&flow=xtls-rprx-vision-udp443"
        val profile = ShareLinkParser.parse(link, "s").valueOrNull()!!
        assertEquals(VlessFlow.VISION_UDP443, assertIs<ProtocolSpec.Vless>(profile.protocol).flow)
        assertTrue(ConfigValidator.validateProfile(profile, "p").none { it.isError })
    }

    @Test
    fun idIsStableAndIgnoresName() {
        val a = ShareLinkParser.parse("vless://$UUID1@203.0.113.11:443?security=tls&sni=a.example.com#One", "s").valueOrNull()!!
        val b = ShareLinkParser.parse("vless://$UUID1@203.0.113.11:443?security=tls&sni=a.example.com#Two", "s").valueOrNull()!!
        assertEquals(a.id, b.id)
    }

    @Test
    fun xhttpAndTrojan() {
        val x = ShareLinkParser.parse("vless://$UUID1@cdn.example.net:443?type=xhttp&security=tls&path=%2Fx&mode=stream-one", "s").valueOrNull()!!
        assertEquals(TransportSpec.XHttp("/x", null, XHttpMode.STREAM_ONE), x.transport)
        val t = ShareLinkParser.parse("trojan://pass@198.51.100.1:443?sni=t.example.org", "s").valueOrNull()!!
        assertIs<SecuritySpec.Tls>(t.security)
        assertEquals(Secret("pass"), (t.protocol as ProtocolSpec.Trojan).password)
    }

    @Test
    fun namesAreNormalizedLikeDocumentAndEmptyMeansAbsent() {
        val p = ShareLinkParser.parse(
            "vless://$UUID1@cdn.example.net:443?type=ws&security=tls&sni=CDN.Example.NET.&host=CDN.Example.NET&path=%2Fws",
            "s",
        ).valueOrNull()!!
        assertEquals("cdn.example.net", (p.security as SecuritySpec.Tls).serverName)
        assertEquals(TransportSpec.WebSocket("/ws", "cdn.example.net"), p.transport)
        val empty = ShareLinkParser.parse("trojan://pass@198.51.100.1:443?sni=&type=ws&host=", "s").valueOrNull()!!
        assertNull((empty.security as SecuritySpec.Tls).serverName)
        assertEquals(TransportSpec.WebSocket("/", null), empty.transport)
    }

    @Test
    fun invalidNamesReachProfileValidation() {
        // Разбор ссылки неверное имя не чинит и не прячет: его отвергает проверка профиля с путём (D-05).
        val sni = ShareLinkParser.parse("trojan://pass@198.51.100.1:443?sni=bad%20name.example.org", "s").valueOrNull()!!
        assertEquals(listOf(DiagCode.SERVER_NAME_INVALID), ConfigValidator.validateProfile(sni, "profiles[0]").map { it.code })
        val host = ShareLinkParser.parse("trojan://pass@198.51.100.1:443?sni=t.example.org&type=ws&host=bad%20host.example.org", "s").valueOrNull()!!
        assertEquals(listOf(DiagCode.DOMAIN_INVALID), ConfigValidator.validateProfile(host, "profiles[0]").map { it.code })
    }

    @Test
    fun emptyPathAndServiceNameMeanAbsent() {
        val ws = ShareLinkParser.parse("trojan://pass@198.51.100.1:443?sni=t.example.org&type=ws&path=", "s").valueOrNull()!!
        assertEquals(TransportSpec.WebSocket("/", null), ws.transport)
        val grpc = ShareLinkParser.parse("trojan://pass@198.51.100.1:443?sni=t.example.org&type=grpc&serviceName=", "s")
        assertEquals(DiagCode.SHARE_LINK_INVALID, grpc.errors.single().code)
    }

    @Test
    fun invalidPathAndServiceNameReachProfileValidation() {
        for (link in listOf(
            "trojan://pass@198.51.100.1:443?sni=t.example.org&type=ws&path=no-slash",
            "trojan://pass@198.51.100.1:443?sni=t.example.org&type=httpupgrade&path=%2Fa%20b",
            "vless://$UUID1@198.51.100.1:443?security=tls&sni=t.example.org&type=xhttp&path=x",
            "trojan://pass@198.51.100.1:443?sni=t.example.org&type=grpc&serviceName=bad%20name",
        )) {
            val p = ShareLinkParser.parse(link, "s").valueOrNull()!!
            assertEquals(listOf(DiagCode.PATH_INVALID), ConfigValidator.validateProfile(p, "profiles[0]").map { it.code }, link)
        }
    }

    @Test
    fun unknownParameterMakesLinkUnusableExplicitly() {
        val r = ShareLinkParser.parse("vless://$UUID1@203.0.113.1:443?security=tls&xyz=1", "s")
        val e = r.errors.single()
        assertEquals(DiagCode.SHARE_LINK_INVALID, e.code)
        assertEquals(DiagCode.SHARE_LINK_PARAM_UNSUPPORTED, e.causes.single().code)
        assertTrue("xyz" in e.causes.single().message)
    }

    private fun enc(json: String): String = java.net.URLEncoder.encode(json, Charsets.UTF_8).replace("+", "%20")

    private fun unsupportedNames(r: Outcome<*>): String {
        val e = r.errors.single()
        assertEquals(DiagCode.SHARE_LINK_INVALID, e.code)
        return e.causes.single { it.code == DiagCode.SHARE_LINK_PARAM_UNSUPPORTED }.message
    }

    @Test
    fun hysteria2Link() {
        val link = "hysteria2://test-password-2@192.0.2.30:8443/?sni=hy2.example.com&obfs=salamander&obfs-password=test-obfs-1#HY2"
        val p = ShareLinkParser.parse(link, "s").valueOrNull()!!
        val proto = assertIs<ProtocolSpec.Hysteria2>(p.protocol)
        assertEquals("test-password-2", proto.password.reveal())
        assertEquals("test-obfs-1", proto.obfsPassword?.reveal())
        assertEquals(TransportSpec.Native, p.transport)
        assertEquals(SecuritySpec.Tls("hy2.example.com", emptyList(), null), p.security)
        assertEquals("HY2", p.name)
        assertTrue(ConfigValidator.validateProfile(p, "p").none { it.isError })
        // hy2:// — то же самое; без obfs — без Salamander.
        val short = ShareLinkParser.parse("hy2://test-password-2@192.0.2.30:8443?sni=hy2.example.com", "s").valueOrNull()!!
        assertEquals(null, (short.protocol as ProtocolSpec.Hysteria2).obfsPassword)
    }

    @Test
    fun hysteria2RejectsWhatIrCannotExpress() {
        val base = "hysteria2://test-password-2@192.0.2.30:8443/?sni=hy2.example.com"
        // Маски finalmask, кроме salamander и udphop (D-107), маски TCP и pinSHA256 (пиннинг) IR не выражает.
        assertTrue("pinsha256" in unsupportedNames(ShareLinkParser.parse("$base&pinSHA256=AA", "s")))
        assertTrue("fm.udp[0] (маска noise)" in unsupportedNames(ShareLinkParser.parse("$base&fm=" + enc("""{"udp":[{"type":"noise"}]}"""), "s")))
        assertTrue("fm.tcp" in unsupportedNames(ShareLinkParser.parse("$base&fm=" + enc("""{"tcp":[]}"""), "s")))
        val obfs = unsupportedNames(ShareLinkParser.parse("$base&obfs=gecko&obfs-password=x", "s"))
        assertTrue("obfs" in obfs && "gecko" !in obfs, obfs)
        assertEquals(DiagCode.INSECURE_TLS_REJECTED, ShareLinkParser.parse("$base&insecure=1", "s").errors.single().code)
        assertTrue(ShareLinkParser.parse("$base&insecure=0", "s").isSuccess)
        for (bad in listOf("$base&obfs=salamander", "$base&obfs-password=x", "hysteria2://test-password-2@192.0.2.30:443,8443/?sni=hy2.example.com")) {
            assertEquals(DiagCode.SHARE_LINK_INVALID, ShareLinkParser.parse(bad, "s").errors.single().code, bad)
        }
    }

    @Test
    fun shadowsocks2022LinkInEveryUserinfoForm() {
        val key = "AAECAwQFBgcICQoLDA0ODw=="
        val plain = "2022-blake3-aes-128-gcm:$key"
        val forms = listOf(
            Base64.getEncoder().encodeToString(plain.toByteArray()),
            Base64.getUrlEncoder().withoutPadding().encodeToString(plain.toByteArray()),
            "2022-blake3-aes-128-gcm:" + key.replace("=", "%3D"),
        )
        for (userinfo in forms) {
            val p = ShareLinkParser.parse("ss://$userinfo@192.0.2.40:8388#SS", "s").valueOrNull() ?: fail(userinfo)
            val proto = assertIs<ProtocolSpec.Shadowsocks>(p.protocol)
            assertEquals(ShadowsocksMethod.BLAKE3_AES_128_GCM to key, proto.method to proto.password.reveal(), userinfo)
            assertEquals(TransportSpec.Tcp to SecuritySpec.None, p.transport to p.security)
            assertTrue(ConfigValidator.validateProfile(p, "p").none { it.isError }, userinfo)
        }
    }

    @Test
    fun shadowsocksClassicAeadImportsPasswordWithoutTreatingItAsAKey() {
        val password = "test-password:with-colon"
        for (method in listOf(ShadowsocksMethod.AES_128_GCM, ShadowsocksMethod.AES_256_GCM, ShadowsocksMethod.CHACHA20_IETF_POLY1305)) {
            val credentials = Base64.getUrlEncoder().withoutPadding().encodeToString("${method.wire}:$password".toByteArray())
            val profile = ShareLinkParser.parse("ss://$credentials@192.0.2.40:8388#AEAD", "s").valueOrNull()!!
            val protocol = assertIs<ProtocolSpec.Shadowsocks>(profile.protocol)
            assertEquals(method, protocol.method)
            assertEquals(password, protocol.password.reveal())
            assertTrue(ConfigValidator.validateProfile(profile, "p").none { it.isError })
        }
        val alias = ShareLinkParser.parse("ss://chacha20-poly1305:test-password@192.0.2.40:8388", "s").valueOrNull()!!
        assertEquals(ShadowsocksMethod.CHACHA20_IETF_POLY1305, assertIs<ProtocolSpec.Shadowsocks>(alias.protocol).method)
    }

    @Test
    fun shadowsocksStreamCiphersAndPluginsAreExplicitlyUnsupported() {
        for (method in listOf("aes-256-cfb", "rc4-md5", "none")) {
            assertTrue("method" in unsupportedNames(ShareLinkParser.parse("ss://$method:test-password@192.0.2.40:8388", "s")))
        }
        val key = Base64.getEncoder().encodeToString("2022-blake3-aes-128-gcm:AAECAwQFBgcICQoLDA0ODw==".toByteArray())
        assertTrue("plugin" in unsupportedNames(ShareLinkParser.parse("ss://$key@192.0.2.40:8388?plugin=obfs-local#P", "s")))
        assertEquals(DiagCode.SHARE_LINK_INVALID, ShareLinkParser.parse("ss://bm9jb2xvbg@192.0.2.40:8388", "s").errors.single().code)
        // Неизвестный «метод» не повторяется: в испорченной ссылке там бывает секрет.
        val r = ShareLinkParser.parse("ss://test-password-9:x@192.0.2.40:8388", "s")
        assertFalse(r.diagnostics.flatMap { it.renderWithCauses() }.any { "test-password-9" in it }, unsupportedNames(r))
    }

    /**
     * D-48: `fm.quicParams.debug` в Xray только включает отладочный журнал
     * перегрузки во всём процессе — запись не теряется, флаг отбрасывается с
     * находкой. Не true/false — отказ; соседние неизвестные ключи — отказ, как раньше.
     */
    @Test
    fun quicDebugFlagIsDroppedWithNote() {
        val base = "hysteria2://test-password-2@192.0.2.30:8443/?sni=hy2.example.com&fm="
        val r = ShareLinkParser.parse(base + "%7B%22quicParams%22%3A%7B%22congestion%22%3A%22bbr%22%2C%22debug%22%3Atrue%7D%7D", "s")
        val p = r.valueOrNull()!!
        assertEquals(Hysteria2Congestion.BBR, (p.protocol as ProtocolSpec.Hysteria2).congestion)
        val note = r.diagnostics.single()
        assertEquals(DiagCode.SHARE_LINK_PARAM_IGNORED, note.code)
        assertFalse(note.isError)
        assertTrue("fm.quicParams.debug" in note.message, note.message)
        // Только debug — без перегрузки.
        val only = ShareLinkParser.parse(base + "%7B%22quicParams%22%3A%7B%22debug%22%3Afalse%7D%7D", "s")
        assertEquals(null, (only.valueOrNull()!!.protocol as ProtocolSpec.Hysteria2).congestion)
        assertEquals(DiagCode.SHARE_LINK_PARAM_IGNORED, only.diagnostics.single().code)
        assertEquals(
            DiagCode.SHARE_LINK_INVALID,
            ShareLinkParser.parse(base + "%7B%22quicParams%22%3A%7B%22debug%22%3A%22yes%22%7D%7D", "s").errors.single().code,
        )
        val other = unsupportedNames(ShareLinkParser.parse(base + enc("""{"quicParams":{"debug":true,"fancyKnob":true}}"""), "s"))
        assertTrue("fm.quicParams.fancyKnob" in other && "debug" !in other, other)
    }

    /**
     * Формат 3 (D-107): `fm` Hysteria2 — параметры QUIC клиента, Salamander и
     * перескок портов — по исходникам Xray 26.9.30; серверные ключи — с
     * находкой; прочее — отказ с названием.
     */
    @Test
    fun finalMaskQuicParamsSalamanderAndHop() {
        val base = "hysteria2://test-password-7@192.0.2.37:8443/?sni=hy2.example.com&fm="
        val fm = """{"quicParams":{"congestion":"Brutal","brutalUp":"100 mbps","brutalDown":"50mbps","bbrProfile":"aggressive",""" +
            """"initStreamReceiveWindow":8388608,"maxIdleTimeout":30,"keepAlivePeriod":10,"disablePathMTUDiscovery":true,""" +
            """"maxIncomingStreams":1024,"disableStatelessReset":true},"udp":[{"type":"salamander","settings":{"password":"test-obfs-7"}},""" +
            """{"type":"udphop","settings":{"mode":"intervalRemote,perConnRemote","interval":"10-30","remotePorts":"20000-20010, 8443"}}]}"""
        val r = ShareLinkParser.parse(base + enc(fm), "s")
        val p = assertIs<ProtocolSpec.Hysteria2>(r.valueOrNull()?.protocol, r.diagnostics.joinToString { it.renderWithCauses().joinToString(" ") })
        assertEquals(Hysteria2Congestion.BRUTAL, p.congestion)
        assertEquals("test-obfs-7", p.obfsPassword?.reveal(), "маска salamander — тот же пароль obfs")
        val q = p.quic!!
        assertEquals(100L * 1024 * 1024 / 8, q.brutalUp, "100 mbps — как у ядра: по 1024, биты в байты")
        assertEquals(50L * 1024 * 1024 / 8, q.brutalDown)
        assertEquals(BbrProfile.AGGRESSIVE, q.bbrProfile)
        assertEquals(8_388_608L, q.initStreamReceiveWindow)
        assertEquals(30, q.maxIdleTimeoutSecs)
        assertEquals(10, q.keepAlivePeriodSecs)
        assertTrue(q.disablePathMtuDiscovery)
        val hop = p.hop!!
        assertEquals(setOf(HopMode.INTERVAL_REMOTE, HopMode.PER_CONN_REMOTE), hop.modes)
        assertEquals(listOf(PortRange(20000, 20010), PortRange(8443, 8443)), hop.ports)
        assertEquals(CountRange(10, 30), hop.interval)
        val ignored = r.diagnostics.filter { it.code == DiagCode.SHARE_LINK_PARAM_IGNORED }.map { it.message }
        assertTrue(ignored.any { "maxIncomingStreams" in it } && ignored.any { "disableStatelessReset" in it }, "серверные ключи — с находкой: $ignored")
        assertTrue(ConfigValidator.validateProfile(r.valueOrNull()!!, "p").none { it.isError })

        // Чего IR не выражает — отказ с названием, без значений.
        val hopIps = """{"udp":[{"type":"udphop","settings":{"mode":"intervalRemote","remotePorts":"20000","remoteIPs":["198.51.100.9"]}}]}"""
        val ips = unsupportedNames(ShareLinkParser.parse(base + enc(hopIps), "s"))
        assertTrue("fm.udp[0].settings.remoteIPs" in ips && "198.51.100.9" !in ips, ips)
        val packetSize = """{"udp":[{"type":"salamander","settings":{"password":"secret-7","packetSize":"100-200"}}]}"""
        val gecko = unsupportedNames(ShareLinkParser.parse(base + enc(packetSize), "s"))
        assertTrue("packetSize" in gecko && "secret-7" !in gecko, gecko)
        for (bad in listOf(
            """{"udp":[{"type":"udphop","settings":{"remotePorts":"20000"}}]}""",
            """{"udp":[{"type":"udphop","settings":{"mode":"sometimes","remotePorts":"20000"}}]}""",
            """{"udp":[{"type":"udphop","settings":{"mode":"intervalLocal","remotePorts":"0-5"}}]}""",
            """{"quicParams":{"brutalUp":"100 furlongs"}}""",
            """{"quicParams":{"brutalUp":100}}""",
            """{"quicParams":{"maxIdleTimeout":"30"}}""",
            """{"udp":[{"type":"salamander","settings":{}}]}""",
        )) {
            assertEquals(DiagCode.SHARE_LINK_INVALID, ShareLinkParser.parse(base + enc(bad), "s").errors.single().code, bad)
        }
        // Пароль obfs и маски salamander — разные: какой верный, не понять.
        val clash = ShareLinkParser.parse(
            "hysteria2://test-password-7@192.0.2.37:8443/?sni=hy2.example.com&obfs=salamander&obfs-password=test-obfs-a&fm=" +
                enc("""{"udp":[{"type":"salamander","settings":{"password":"test-obfs-b"}}]}"""),
            "s",
        )
        assertEquals(DiagCode.SHARE_LINK_INVALID, clash.errors.single().code)
        // force-brutal без скорости отдачи ядро не принимает — и проверка профиля тоже.
        val force = ShareLinkParser.parse(base + enc("""{"quicParams":{"congestion":"force-brutal"}}"""), "s").valueOrNull()!!
        assertTrue(ConfigValidator.validateProfile(force, "p").any { it.code == DiagCode.TRANSPORT_SETTING_INVALID })
    }

    /** Скорость Brutal — как `Bandwidth.Bps` Xray 26.9.30: единицы по 1024, биты в байты. */
    @Test
    fun brutalBandwidthReadsLikeTheCore() {
        assertEquals(125L, ShareLinkParser.bandwidth("1000"))
        assertEquals(128L, ShareLinkParser.bandwidth("1k"))
        assertEquals(131_072L, ShareLinkParser.bandwidth("1 Mbps"))
        assertEquals(1024L * 1024 * 1024 / 8, ShareLinkParser.bandwidth("1gb"))
        assertEquals(196_608L, ShareLinkParser.bandwidth("1.5m"))
        assertEquals(0L, ShareLinkParser.bandwidth(" "))
        assertEquals(null, ShareLinkParser.bandwidth("fast"))
        assertEquals(null, ShareLinkParser.bandwidth("10 mibps"))
    }

    /**
     * `fm` у VLESS и Trojan (D-107): журнал телефона 31.10.2026 — «неподдержанные
     * параметры: fm» без ключей. Теперь отказ называет ключи и типы масок,
     * без значений, и имена переживают строгую копию журнала; `fm` без масок
     * — как без него.
     */
    @Test
    fun finalMaskOnVlessNamesItsKeys() {
        val base = "vless://$UUID1@203.0.113.11:443?security=tls&sni=www.example.com"
        val fm = enc(
            """{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"100-200"}}],""" +
                """"udp":[{"type":"noise"},{"type":"Bad Type!"}],"quicParams":{"congestion":"bbr"},"other":1}""",
        )
        val names = unsupportedNames(ShareLinkParser.parse("$base&fm=$fm", "s")).removePrefix("неподдержанные параметры: ")
        assertEquals("fm.other, fm.quicParams.congestion, fm.tcp[0] (маска fragment), fm.udp[0] (маска noise), fm.udp[1]", names)
        assertFalse("tlshello" in names || "100-200" in names || "Bad" in names, names)
        // Ключи Xray переживают строгую копию журнала; незнакомое имя в строчных — как имя хоста.
        val strict = com.dpsmpx.dppass.diagnostics.Redactor(com.dpsmpx.dppass.diagnostics.Redactor.Level.STRICT).redact(names)
        assertEquals(names.replace("fm.other", "<host>"), strict)
        val trojan = ShareLinkParser.parse("trojan://test-password-2@203.0.113.12:443?sni=www.example.com&fm=%5B1%5D", "s")
        assertEquals("неподдержанные параметры: fm (не объект JSON)", unsupportedNames(trojan))
        for (empty in listOf("", "%7B%7D", "%20")) {
            val r = ShareLinkParser.parse("$base&fm=$empty", "s")
            assertTrue(r is Outcome.Success, "fm=«$empty» — как без него: ${r.diagnostics.map { it.render() }}")
        }
    }

    @Test
    fun fragmentAndVcnAreReportedFromFieldsOnlyWithoutTheirValues() {
        val base = "vless://$UUID1@203.0.113.11:443?security=tls&sni=www.example.com"
        fun details(query: String): List<DiagCode> {
            val r = assertIs<Outcome.Failure>(ShareLinkParser.parse("$base&$query", "s"))
            assertTrue(r.diagnostics.flatMap { it.renderWithCauses() }.none { "private-value" in it })
            val cause = r.errors.single().causes.single()
            assertEquals(DiagCode.SHARE_LINK_PARAM_UNSUPPORTED, cause.code)
            return cause.causes.map { it.code }
        }
        val fm = enc("""{"tcp":[{"type":"fragment","settings":{"length":"private-value"}},{"type":"fragment"}]}""")
        val fragment = DiagCode.SHARE_LINK_TCP_FRAGMENT_REJECTED
        val cert = DiagCode.SHARE_LINK_CERT_NAME_UNSUPPORTED
        assertEquals(listOf(fragment, cert), details("fm=$fm&VCN=private-value"))
        assertEquals(listOf(fragment), details("fm=$fm"))
        assertEquals(listOf(cert), details("vcn=private-value"))
        assertTrue(details("fm=" + enc("""{"udp":[{"type":"fragment"}],"vcn":"private-value"}""")).isEmpty())
        assertTrue(details("other=fragment&fm=private-value").isEmpty())
    }

    /** Формат 2 (D-37): отпечатки, `extra` XHTTP и `fm` Hysteria2 из ссылок панели. */
    @Test
    fun formatV2LinkParameters() {
        val qq = ShareLinkParser.parse("vless://$UUID1@203.0.113.11:443?security=reality&sni=www.example.com&pbk=$KEY&fp=qq&flow=xtls-rprx-vision", "s")
        assertEquals(TlsFingerprint.QQ, (qq.valueOrNull()!!.security as SecuritySpec.Reality).fingerprint)
        val edge = ShareLinkParser.parse("vless://$UUID1@cdn.example.net:443?type=ws&security=tls&sni=cdn.example.net&path=%2Fws&fp=edge", "s")
        assertEquals(TlsFingerprint.EDGE, (edge.valueOrNull()!!.security as SecuritySpec.Tls).fingerprint)

        val extra = "%7B%22xPaddingBytes%22%3A%22100-1000%22%2C%22noGRPCHeader%22%3Atrue%2C%22xmux%22%3A" +
            "%7B%22maxConcurrency%22%3A%2216-32%22%2C%22maxConnections%22%3A0%2C%22hKeepAlivePeriod%22%3A0%7D%7D"
        val x = ShareLinkParser.parse("vless://$UUID1@203.0.113.26:443?type=xhttp&security=reality&sni=www.example.com&pbk=$KEY&path=%2Fx&extra=$extra", "s")
        val e = (x.valueOrNull()!!.transport as TransportSpec.XHttp).extra
        assertEquals(XHttpExtra(xPaddingBytes = CountRange(100, 1000), noGrpcHeader = true, xmux = Xmux(maxConcurrency = CountRange(16, 32))), e)
        assertTrue(ConfigValidator.validateProfile(x.valueOrNull()!!, "p").none { it.isError })

        val hy2 = ShareLinkParser.parse(
            "hysteria2://test-password-2@192.0.2.30:8443/?sni=hy2.example.com&fm=%7B%22quicParams%22%3A%7B%22congestion%22%3A%22bbr%22%7D%7D",
            "s",
        )
        assertEquals(Hysteria2Congestion.BBR, (hy2.valueOrNull()!!.protocol as ProtocolSpec.Hysteria2).congestion)

        // Незнакомый ключ — отказ с названием, без значения.
        val headers = unsupportedNames(
            ShareLinkParser.parse(
                "vless://$UUID1@203.0.113.26:443?type=xhttp&security=tls&sni=a.example.com&extra=%7B%22headers%22%3A%7B%22x%22%3A%22secret-9%22%7D%7D",
                "s",
            ),
        )
        assertTrue("extra.headers" in headers && "secret-9" !in headers, headers)
        // brutal — с формата 3 (D-107); незнакомое управление перегрузкой — отказ.
        val cubic = ShareLinkParser.parse("hysteria2://test-password-2@192.0.2.30:8443/?fm=" + enc("""{"quicParams":{"congestion":"cubic"}}"""), "s")
        assertEquals(DiagCode.SHARE_LINK_INVALID, cubic.errors.single().code)
        // extra у другого транспорта и не-JSON — отказ.
        assertTrue("extra" in unsupportedNames(ShareLinkParser.parse("vless://$UUID1@203.0.113.1:443?security=tls&sni=a.example.com&extra=%7B%7D", "s")))
        assertEquals(
            DiagCode.SHARE_LINK_INVALID,
            ShareLinkParser.parse("vless://$UUID1@203.0.113.1:443?type=xhttp&security=tls&sni=a.example.com&extra=nope", "s").errors.single().code,
        )
        // Оба предела xmux — ссылка разбирается, профиль отвергает проверка (как у документа).
        val both = ShareLinkParser.parse(
            "vless://$UUID1@203.0.113.1:443?type=xhttp&security=tls&sni=a.example.com&extra=%7B%22xmux%22%3A%7B%22maxConcurrency%22%3A2%2C%22maxConnections%22%3A3%7D%7D",
            "s",
        )
        assertEquals(listOf(DiagCode.TRANSPORT_SETTING_INVALID), ConfigValidator.validateProfile(both.valueOrNull()!!, "p").map { it.code })
    }

    @Test
    fun insecureIsRejected() {
        val r = ShareLinkParser.parse("vless://$UUID1@203.0.113.1:443?security=tls&allowInsecure=1", "s")
        assertEquals(DiagCode.INSECURE_TLS_REJECTED, r.errors.single().code)
    }

    @Test
    fun malformedLinksNeverThrowAndNeverEchoSecrets() {
        val malformed = listOf(
            "vless://",
            "vless://@:",
            "vless://$UUID1@[::1:443",
            "vless://$UUID1@h:99999",
            "vless://$UUID1@h:443?a=%zz",
            "vless://$UUID1@h:443?a=1&a=2",
            "nonsense",
        )
        for (bad in malformed) {
            val r = ShareLinkParser.parse(bad, "s")
            assertIs<Outcome.Failure>(r, bad)
            assertFalse(r.diagnostics.any { UUID1 in it.message }, bad)
        }
    }
}

class MetadataParserTest {
    @Test
    fun blankValuesMeanNotSet() {
        // Так Remnawave присылает незаполненные поля: пустой заголовок — не ошибка и не директива.
        val r = MetadataParser.parse(
            mapOf("support-url" to "", "profile-update-interval" to " ", "subscription-userinfo" to "", "routing" to "", "hide-settings" to "1"),
            emptyMap(),
        )
        assertTrue(r.notes.none { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID }, r.notes.joinToString { it.message })
        val ignored = r.notes.single { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED }.message
        assertTrue("hide-settings" in ignored && "routing" !in ignored, ignored)
        assertEquals(SubscriptionMetadata(), r.metadata)
    }

    @Test
    fun safeFieldsApplyControlDirectivesDoNot() {
        val r = MetadataParser.parse(
            mapOf(
                "profile-title" to "base64:0J/RgNC40LzQtdGA",
                "subscription-userinfo" to "upload=1; download=2; total=3; expire=4",
                "new-url" to "https://x.example.com/t",
            ),
            mapOf("hide-settings" to "1", "profile-update-interval" to "6"),
        )
        assertEquals("Пример", r.metadata.title)
        assertEquals(TrafficInfo(1, 2, 3, 4), r.metadata.traffic)
        assertEquals(6, r.metadata.updateIntervalHours)
        val ignored = r.notes.single { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED }
        assertTrue("new-url" in ignored.message && "hide-settings" in ignored.message)
        assertFalse("x.example.com" in ignored.message, "значения директив не попадают в сообщение")
    }

    @Test
    fun ignoredDirectiveDiagnosticsUseOnlyFixedLabels() {
        val privateKey = "dns-private-token"
        val bodyKey = "private-body-token\nforged-line"
        val result = MetadataParser.parse(
            mapOf(privateKey to "private-value", "hide-settings" to "1", "profile-title" to "Valid"),
            mapOf(bodyKey to "another-value", "new-url" to "https://example.test/private"),
        )
        val note = result.notes.single { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED }.message
        assertTrue("dns-" in note)
        assertTrue("hide-settings" in note)
        assertTrue("new-url" in note)
        assertTrue("прочие поля" in note)
        for (secret in listOf(privateKey, bodyKey, "private-value", "another-value", "example.test/private")) {
            assertFalse(secret in note)
        }
        assertEquals("Valid", result.metadata.title)
    }

    /** Название поставщика — по тому же правилу, что имя подписки: без управляющих символов, и DEL, и C1. */
    @Test
    fun providerTitleWithControlCharactersIsDropped() {
        for (title in listOf("base64:VlBOwoV4", "base64:VlBOfw==")) {
            val r = MetadataParser.parse(mapOf("profile-title" to title), emptyMap())
            assertNull(r.metadata.title, title)
            assertEquals(1, r.notes.count { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID }, title)
        }
    }

    @Test
    fun encodedMetadataRequiresValidUtf8AndPreservesOrdinaryText() {
        for (invalid in listOf("base64:/w==", "base64:!!!", "base64:AAE=")) {
            val result = MetadataParser.parse(
                mapOf("profile-title" to invalid, "announce" to invalid),
                emptyMap(),
            )
            assertNull(result.metadata.title)
            assertNull(result.metadata.announce)
            assertEquals(2, result.notes.count { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID })
            assertTrue(result.notes.none { invalid in it.message })
        }
        val result = MetadataParser.parse(mapOf("announce" to "Line one\nLine two"), emptyMap())
        assertEquals("Line one\nLine two", result.metadata.announce)
    }

    @Test
    fun supportUrlsRequireValidHttpsAuthorityWithoutUserInfo() {
        for (invalid in listOf("https://", "https:///help", "https://user:token@example.test/help", "https://example.test:65536/help")) {
            val result = MetadataParser.parse(mapOf("support-url" to invalid), emptyMap())
            assertNull(result.metadata.supportUrl)
            assertEquals(1, result.notes.count { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID })
            assertTrue(result.notes.none { invalid in it.message })
        }
        val url = "https://example.test:8443/help?q=1#faq"
        assertEquals(url, MetadataParser.parse(mapOf("support-url" to url), emptyMap()).metadata.supportUrl)
    }

    @Test
    fun metadataUrlsRejectZeroOrMissingPortAndControlCharacters() {
        for (invalid in listOf(
            "https://example.test:0/help",
            "https://example.test:/help",
            "https://[2001:db8::1]:/help",
            "https://[2001:db8::1]:0/help",
            "https://example.test:+443/help",
            "\nhttps://example.test/help",
            "https://example.test/help\r",
            "https://example.test/a\u0000b",
        )) {
            val result = MetadataParser.parse(
                mapOf("support-url" to invalid, "profile-web-page-url" to invalid, "profile-title" to "Valid"),
                emptyMap(),
            )
            assertNull(result.metadata.supportUrl)
            assertNull(result.metadata.webPageUrl)
            assertEquals("Valid", result.metadata.title)
            assertEquals(2, result.notes.count { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID })
            assertTrue(result.notes.none { invalid in it.message })
        }
    }

    @Test
    fun metadataUrlsPreserveValidIpv6PortQueryFragmentAndHttpWhitespace() {
        val url = "https://[2001:db8::1]:65535/a%20b?q=x%2By#faq"
        val result = MetadataParser.parse(
            mapOf("support-url" to " \t$url\t ", "profile-web-page-url" to "HTTPS://example.test:1/help"),
            emptyMap(),
        )
        assertEquals(url, result.metadata.supportUrl)
        assertEquals("HTTPS://example.test:1/help", result.metadata.webPageUrl)
        assertTrue(result.notes.none { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID })
    }

    @Test
    fun trafficMetadataRejectsDuplicateKeysIgnoringCase() {
        for (invalid in listOf("upload=1; upload=1", "total=100; TOTAL=200", "expire=0; expire=300")) {
            val result = MetadataParser.parse(
                mapOf("subscription-userinfo" to invalid, "profile-title" to "Valid"),
                emptyMap(),
            )
            assertNull(result.metadata.traffic)
            assertEquals("Valid", result.metadata.title)
            assertEquals(1, result.notes.count { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID })
        }
        val result = MetadataParser.parse(mapOf("subscription-userinfo" to "UPLOAD=1; download=2; expire=0"), emptyMap())
        assertEquals(TrafficInfo(1, 2, null, null), result.metadata.traffic)
    }

    @Test
    fun nonHttpsLinksAreNotAccepted() {
        val r = MetadataParser.parse(mapOf("support-url" to "http://support.example.com", "profile-web-page-url" to "javascript:alert(1)"), emptyMap())
        assertNull(r.metadata.supportUrl)
        assertNull(r.metadata.webPageUrl)
        assertEquals(2, r.notes.count { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID })
    }
}

class SubscriptionUpdaterTest {
    private val clock = ManualClock(1000)
    private val links = "vless://$UUID1@203.0.113.11:443?security=tls&sni=a.example.com#A\ntrojan://p@198.51.100.2:443#B\n"
    private val passAll = ProfileFilter { ps, _ -> FilterResult(ps, emptyList()) }

    private fun sub() = Subscription(SubscriptionId("sub1"), "Sub", SubscriptionSource.Url(Secret("https://sub.example.com/token123")))

    private fun fetcher(body: String) = SubscriptionFetcher { _, _ -> Outcome.Success(FetchedPayload(body.toByteArray(), emptyMap(), clock.nowMillis())) }

    @Test
    fun reviewUsesOriginalPathsAndCannotReplaceAnUnchangedRevision() = runBlocking {
        val source = fetcher("tuic://synthetic\n$links")
        val updater = SubscriptionUpdater(source, clock, "test", reviewUnchanged = true)
        val candidate = assertIs<UpdateResult.Ready>(updater.update(sub(), passAll)).candidate
        val accepted = candidate.subscription.recordSuccess(candidate.revision, candidate.metadata)
        val incompatible = ProfileFilter { profiles, paths ->
            assertEquals(2, profiles.size)
            assertEquals(listOf("entry[1]", "entry[2]"), paths)
            FilterResult(emptyList(), paths.map { Diagnostic.warning(DiagCode.PROFILE_EXCLUDED_UNSUPPORTED, "тест", it) })
        }
        val result = assertIs<UpdateResult.Unchanged>(updater.update(accepted, incompatible))
        assertTrue(result.profilesReviewed)
        assertEquals(accepted, result.subscription)
        assertEquals(listOf("entry[0]", "entry[1]", "entry[2]"), result.diagnostics.mapNotNull { it.path })
        assertTrue(result.diagnostics.none { it.isError })
    }

    @Test
    fun readyThenUnchanged() = runBlocking {
        val r = SubscriptionUpdater(fetcher(links), clock, "test").update(sub(), passAll)
        val ready = assertIs<UpdateResult.Ready>(r)
        assertEquals(2, ready.candidate.profiles.size)
        val updated = ready.candidate.subscription.recordSuccess(ready.candidate.revision, ready.candidate.metadata)
        val again = SubscriptionUpdater(fetcher(links), clock, "test").update(updated, passAll)
        assertTrue(again is UpdateResult.Unchanged, "ожидалось Unchanged, есть $again")
    }

    @Test
    fun thrownFetchFailurePreservesRevisionAndMetadataWithoutLeakingException() = runBlocking {
        val ready = assertIs<UpdateResult.Ready>(SubscriptionUpdater(fetcher(links), clock, "test").update(sub(), passAll)).candidate
        val accepted = ready.subscription.recordSuccess(ready.revision, ready.metadata)
        clock.advance(2000)
        val failed = assertIs<UpdateResult.Failed>(
            SubscriptionUpdater(
                SubscriptionFetcher { _, _ -> throw java.io.IOException("private-url-token") }, clock, "test",
            ).update(accepted, ProfileFilter { _, _ -> error("must not filter after fetch failure") }),
        )
        assertEquals(accepted.lastSuccessful, failed.subscription.lastSuccessful)
        assertEquals(accepted.metadata, failed.subscription.metadata)
        assertEquals(accepted.revisionCounter, failed.subscription.revisionCounter)
        assertEquals(clock.nowMillis(), failed.subscription.lastFailed?.failedAtMillis)
        assertTrue(failed.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_FETCH_FAILED })
        assertFalse(failed.diagnostics.joinToString { it.render() }.contains("private-url-token"))
    }

    @Test
    fun fetchCancellationIsNotRecordedAsProviderFailure() = runBlocking {
        val updater = SubscriptionUpdater(
            SubscriptionFetcher { _, _ -> throw CancellationException("cancel") }, clock, "test",
        )
        assertFailsWith<CancellationException> { updater.update(sub(), passAll) }
        assertNull(sub().lastFailed)
    }

    @Test
    fun cancellationDuringBackendFilterNeverReturnsReadyOrFailed() = runBlocking {
        for (returnUsable in listOf(true, false)) {
            var returned = false
            var entered = false
            val child = launch {
                val owner = currentCoroutineContext()[Job]!!
                val filter = ProfileFilter { profiles, _ ->
                    entered = true
                    owner.cancel()
                    FilterResult(if (returnUsable) profiles else emptyList(), emptyList())
                }
                SubscriptionUpdater(fetcher(links), clock, "test").update(sub(), filter)
                returned = true
            }
            child.join()
            assertTrue(entered)
            assertTrue(child.isCancelled)
            assertFalse(returned)
        }
    }

    @Test
    fun unchangedBodyRefreshesInformationalHeadersWithoutNewRevision() = runBlocking {
        var headers = mapOf("profile-title" to "First", "subscription-userinfo" to "upload=1; download=2; total=100; expire=300")
        val fetch = SubscriptionFetcher { _, _ ->
            Outcome.Success(FetchedPayload(links.toByteArray(), headers, clock.nowMillis()))
        }
        val updater = SubscriptionUpdater(fetch, clock, "test")
        val ready = assertIs<UpdateResult.Ready>(updater.update(sub(), passAll)).candidate
        val accepted = ready.subscription.recordSuccess(ready.revision, ready.metadata)
        headers = mapOf("profile-title" to "Second", "subscription-userinfo" to "upload=3; download=4; total=100; expire=500")
        val unchanged = assertIs<UpdateResult.Unchanged>(
            updater.update(
                accepted,
                ProfileFilter { _, _ ->
                    error("unchanged revision must not filter or activate servers")
                },
            ),
        )
        assertEquals(accepted.lastSuccessful, unchanged.subscription.lastSuccessful)
        assertEquals(accepted.revisionCounter, unchanged.subscription.revisionCounter)
        assertEquals("Second", unchanged.subscription.metadata.title)
        assertEquals(TrafficInfo(3, 4, 100, 500), unchanged.subscription.metadata.traffic)
        assertEquals(accepted.updatePolicy, unchanged.subscription.updatePolicy)
        assertEquals(accepted.binding, unchanged.subscription.binding)
    }

    @Test
    fun unchangedBodyUsesBodyMetadataWhenHeaderDisappears() = runBlocking {
        val body = "#profile-title: Body title\n#announce: Body notice\n" + links
        var headers = mapOf("profile-title" to "Header title", "support-url" to "https://example.test/help")
        val fetch = SubscriptionFetcher { _, _ ->
            Outcome.Success(FetchedPayload(body.toByteArray(), headers, clock.nowMillis()))
        }
        val updater = SubscriptionUpdater(fetch, clock, "test")
        val first = assertIs<UpdateResult.Ready>(updater.update(sub(), passAll)).candidate
        val accepted = first.subscription.recordSuccess(first.revision, first.metadata)
        headers = emptyMap()
        val second = assertIs<UpdateResult.Unchanged>(updater.update(accepted, passAll)).subscription
        assertEquals("Body title", second.metadata.title)
        assertEquals("Body notice", second.metadata.announce)
        assertNull(second.metadata.supportUrl)
        assertEquals(accepted.lastSuccessful, second.lastSuccessful)
    }

    @Test
    fun ambiguousControlHeadersFromOtherFetcherPreserveRevision() = runBlocking {
        val ready = assertIs<UpdateResult.Ready>(SubscriptionUpdater(fetcher(links), clock, "test").update(sub(), passAll)).candidate
        val accepted = ready.subscription.recordSuccess(ready.revision, ready.metadata)
        for (headers in listOf(
            mapOf("routing" to "one", "Routing" to "two"),
            mapOf("x-hwid-not-supported" to "true", "X-HWID-NOT-SUPPORTED" to "false"),
            mapOf("x-hwid-max-devices-reached" to "true, false"),
            mapOf("x-hwid-not-supported" to "yes"),
        )) {
            val fetch = SubscriptionFetcher { _, _ ->
                Outcome.Success(FetchedPayload(links.toByteArray(), headers, clock.nowMillis()))
            }
            val result = SubscriptionUpdater(fetch, clock, "test")
                .update(accepted, ProfileFilter { _, _ -> error("ambiguous response must not be filtered") })
            val failed = assertIs<UpdateResult.Failed>(result)
            assertEquals(accepted.lastSuccessful, failed.subscription.lastSuccessful)
            assertEquals(accepted.metadata, failed.subscription.metadata)
            assertEquals(accepted.revisionCounter, failed.subscription.revisionCounter)
            assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, failed.subscription.lastFailed?.reason?.code)
        }
    }

    @Test
    fun invalidMetadataAndDeviceRefusalDoNotCreateNewRevision() = runBlocking {
        var headers = mapOf("profile-title" to "Valid")
        val fetch = SubscriptionFetcher { _, _ ->
            Outcome.Success(FetchedPayload(links.toByteArray(), headers, clock.nowMillis()))
        }
        val updater = SubscriptionUpdater(fetch, clock, "test")
        val first = assertIs<UpdateResult.Ready>(updater.update(sub(), passAll)).candidate
        val accepted = first.subscription.recordSuccess(first.revision, first.metadata)
        headers = mapOf("profile-title" to "invalid\nname", "dns-override" to "ignored")
        val second = assertIs<UpdateResult.Unchanged>(updater.update(accepted, passAll))
        assertNull(second.subscription.metadata.title)
        assertTrue(second.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID })
        assertTrue(second.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED })
        assertEquals(accepted.lastSuccessful, second.subscription.lastSuccessful)
        headers = mapOf("x-hwid-not-supported" to "true")
        val failure = assertIs<UpdateResult.Failed>(updater.update(accepted, passAll))
        assertEquals(accepted.metadata, failure.subscription.metadata)
        assertEquals(accepted.lastSuccessful, failure.subscription.lastSuccessful)
    }

    /**
     * 6 октября 2026, телефон автора: одна и та же ссылка под двумя именами дала два
     * профиля с одним id; конфигурация активировалась, а при перезапуске не прочиталась
     * (ID_DUPLICATE) и ушла в карантин. Второй профиль с тем же id — пропуск с находкой.
     */
    @Test
    fun sameLinkUnderTwoNamesIsOneServer() = runBlocking {
        val body = "vless://$UUID1@203.0.113.11:443?security=tls&sni=a.example.com#Первый\n" +
            "vless://$UUID1@203.0.113.11:443?security=tls&sni=a.example.com#Второй\n" +
            "trojan://p@198.51.100.2:443#B\n"
        val ready = assertIs<UpdateResult.Ready>(SubscriptionUpdater(fetcher(body), clock, "test").update(sub(), passAll))
        assertEquals(listOf("Первый", "B"), ready.candidate.profiles.map { it.name })
        assertEquals(ready.candidate.profiles.map { it.id }.distinct(), ready.candidate.profiles.map { it.id })
        val skipped = ready.diagnostics.single { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED }
        assertTrue("Второй" in skipped.message && "Первый" in skipped.message, skipped.message)
        assertEquals(2, ready.candidate.revision.profileCount)
    }

    @Test
    fun failureKeepsLastSuccessfulRevision() = runBlocking {
        val ready = SubscriptionUpdater(fetcher(links), clock, "test").update(sub(), passAll) as UpdateResult.Ready
        val good = ready.candidate.subscription.recordSuccess(ready.candidate.revision, ready.candidate.metadata)
        val r = SubscriptionUpdater(fetcher("<html>oops</html>"), clock, "test").update(good, passAll)
        val failed = assertIs<UpdateResult.Failed>(r)
        assertEquals(good.lastSuccessful, failed.subscription.lastSuccessful)
        assertEquals(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, failed.subscription.lastFailed!!.reason.code)
    }

    @Test
    fun filterExclusionsAreExplicit() = runBlocking {
        val onlyTrojan = ProfileFilter { ps, _ ->
            FilterResult(
                ps.filter {
                    it.protocol is ProtocolSpec.Trojan
                },
                listOf(com.dpsmpx.dppass.diagnostics.Diagnostic.warning(DiagCode.PROFILE_EXCLUDED_UNSUPPORTED, "x")),
            )
        }
        val r = SubscriptionUpdater(fetcher(links), clock, "test").update(sub(), onlyTrojan) as UpdateResult.Ready
        assertEquals(1, r.candidate.profiles.size)
        assertTrue(r.diagnostics.any { it.code == DiagCode.PROFILE_EXCLUDED_UNSUPPORTED })
    }

    @Test
    fun findingsOfCheckAndFilterNameTheEntryOfTheBody() = runBlocking {
        // Запись 1 не разобрана, у записи 2 неверное имя TLS, запись 3 исключает фильтр:
        // путь каждой находки — номер записи тела, как у разбора, а не номер среди уцелевших.
        val body = "vless://$UUID1@203.0.113.11:443?security=tls&sni=a.example.com#A\n" +
            "trojan://198.51.100.40:443\n" +
            "trojan://pass@198.51.100.1:443?sni=bad%20name.example.org#Bad\n" +
            "trojan://q@198.51.100.3:443#C\n"
        val given = mutableListOf<String>()
        val noC = ProfileFilter { ps, paths ->
            given += paths
            FilterResult(
                ps.filter { it.name != "C" },
                ps.indices.filter { ps[it].name == "C" }.map {
                    com.dpsmpx.dppass.diagnostics.Diagnostic.warning(DiagCode.PROFILE_EXCLUDED_UNSUPPORTED, "сервер «C» исключён", paths[it])
                },
            )
        }
        val r = SubscriptionUpdater(fetcher(body), clock, "test").update(sub(), noC) as UpdateResult.Ready
        assertEquals(listOf("entry[0]", "entry[3]"), given, "фильтр получает места записей в теле")
        val placed = r.diagnostics
            .filter { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED || it.code == DiagCode.PROFILE_EXCLUDED_UNSUPPORTED }
            .map { it.code to it.path }
        assertEquals(
            listOf(
                DiagCode.SUBSCRIPTION_ENTRY_SKIPPED to "entry[1]",
                DiagCode.SUBSCRIPTION_ENTRY_SKIPPED to "entry[2]",
                DiagCode.PROFILE_EXCLUDED_UNSUPPORTED to "entry[3]",
            ),
            placed,
        )
    }

    @Test
    fun fetchFailureKeepsCause() = runBlocking {
        val f = SubscriptionFetcher { _, _ -> Outcome.failure(DiagCode.ENDPOINT_UNREACHABLE, "timeout") }
        val r = SubscriptionUpdater(f, clock, "test").update(sub(), passAll) as UpdateResult.Failed
        val reason = r.subscription.lastFailed!!.reason
        assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, reason.code)
        assertEquals(DiagCode.ENDPOINT_UNREACHABLE, reason.causes.single().code)
    }

    /** Заглушка Remnawave при лимите устройств — синтетическая: нулевой UUID на 0.0.0.0. */
    private val placeholder = "vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?encryption=none&type=tcp&security=none#App%20not%20supported\n"

    private fun recording(sent: MutableList<SubscriptionRequest>, body: String, headers: Map<String, String> = emptyMap()) =
        SubscriptionFetcher { request, _ ->
            sent += request
            Outcome.Success(FetchedPayload(body.toByteArray(), headers, clock.nowMillis()))
        }

    @Test
    fun requestHasNoDeviceIdUnlessEnabled() = runBlocking {
        val sent = mutableListOf<SubscriptionRequest>()
        SubscriptionUpdater(recording(sent, links), clock, "1.2.3").update(sub(), passAll)
        val request = sent.single()
        assertNull(request.deviceId, "без согласия идентификатор не отправляется (D-12, D-33)")
        assertEquals("DPpass/1.2.3", request.userAgent)
        assertEquals(sub().source, request.source)

        val id = DeviceId.generate()
        SubscriptionUpdater(recording(sent, links), clock, "1.2.3").update(sub().copy(deviceId = id), passAll)
        assertEquals(id, sent.last().deviceId)
        // Больше ничего об устройстве в запросе нет: только адрес, User-Agent и идентификатор подписки.
        assertEquals(
            setOf("source", "userAgent", "deviceId"),
            SubscriptionRequest::class.java.declaredFields.filter {
                !Modifier.isStatic(it.modifiers)
            }.map { it.name }.toSet(),
        )
    }

    @Test
    fun deviceIdsAreRandomPerSubscription() {
        val ids = List(200) { DeviceId.generate().reveal() }
        assertEquals(ids.size, ids.toSet().size, "значения повторились")
        for (v in ids) {
            assertTrue(DeviceId.FORMAT.matches(v) && v.length == 32 && v.all { it in "0123456789abcdef" }, "не 32 шестнадцатеричные цифры")
        }
        assertFalse(ids.first() in DeviceId.generate().toString(), "Secret печатает значение")
    }

    @Test
    fun deviceRefusalsAreNamedAndPlaceholderIsNotImported() = runBlocking {
        val ready = SubscriptionUpdater(fetcher(links), clock, "test").update(sub(), passAll) as UpdateResult.Ready
        val good = ready.candidate.subscription.recordSuccess(ready.candidate.revision, ready.candidate.metadata)
        val cases = listOf(
            mapOf("X-Hwid-Active" to "true", "X-Hwid-Not-Supported" to "true") to DiagCode.SUBSCRIPTION_DEVICE_ID_REQUIRED,
            mapOf("x-hwid-active" to "true", "x-hwid-max-devices-reached" to "true") to DiagCode.SUBSCRIPTION_DEVICE_LIMIT_REACHED,
        )
        for ((headers, code) in cases) {
            val r = SubscriptionUpdater(recording(mutableListOf(), placeholder, headers), clock, "test").update(good, passAll)
            val failed = assertIs<UpdateResult.Failed>(r, "$code")
            assertEquals(code, failed.subscription.lastFailed!!.reason.code)
            assertEquals(good.lastSuccessful, failed.subscription.lastSuccessful, "удачная ревизия не тронута (D-08)")
            // Заглушка не разбиралась: ни одной находки о её «сервере».
            assertTrue(failed.diagnostics.none { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED }, "$code: заглушка разобрана как сервер")
        }
        // С включённым идентификатором — другая подсказка: идентификатор не принят, а не «включите его».
        val withId = good.copy(deviceId = DeviceId.generate())
        val r = SubscriptionUpdater(recording(mutableListOf(), placeholder, cases[0].first), clock, "test").update(withId, passAll) as UpdateResult.Failed
        assertTrue("не принял" in r.subscription.lastFailed!!.reason.message)
    }

    @Test
    fun oversizedPayloadIsRejected() = runBlocking {
        val s = sub().copy(fetchPolicy = FetchPolicy(maxBytes = 10))
        val r = SubscriptionUpdater(fetcher(links), clock, "test").update(s, passAll) as UpdateResult.Failed
        assertEquals(DiagCode.SUBSCRIPTION_TOO_LARGE, r.subscription.lastFailed!!.reason.code)
    }
}

/** Когда пора обновлять подписку в фоне (D-39). */
class UpdateScheduleTest {
    private val hour = 60 * 60_000L
    private val base = Subscription(SubscriptionId("s1"), "S", SubscriptionSource.Url(Secret("https://sub.example.com/t")))
    private fun failure(at: Long) = FailedRevision(null, at, com.dpsmpx.dppass.diagnostics.Diagnostic.error(DiagCode.SUBSCRIPTION_FETCH_FAILED, "x"))

    @Test
    fun intervalsFailuresAndOff() {
        assertTrue(UpdateSchedule.due(base, 0), "ни разу не проверялась — пора")
        val checked = base.copy(lastCheckedMillis = 10 * hour)
        assertFalse(UpdateSchedule.due(checked, 21 * hour))
        assertTrue(UpdateSchedule.due(checked, 22 * hour), "12 часов по умолчанию")
        assertEquals(hour, UpdateSchedule.waitMillis(checked, 21 * hour))
        // После неудачи — не раньше чем через 30 минут.
        val failed = checked.copy(lastFailed = failure(22 * hour))
        assertFalse(UpdateSchedule.due(failed, 22 * hour + 29 * 60_000))
        assertTrue(UpdateSchedule.due(failed, 22 * hour + 30 * 60_000))
        // Удачная ревизия без отметки проверки (версия 1 хранения) — срок от неё.
        val legacy = base.copy(lastSuccessful = SubscriptionRevision(1, "c", 5 * hour, 3))
        assertFalse(UpdateSchedule.due(legacy, 16 * hour))
        assertTrue(UpdateSchedule.due(legacy, 17 * hour))
        // Выключено — никогда.
        val off = checked.copy(updatePolicy = UpdatePolicy(intervalMinutes = null))
        assertFalse(UpdateSchedule.due(off, 1000 * hour))
        assertNull(UpdateSchedule.waitMillis(off, 0))
    }
}

/** Хранение версии 2 (D-39, D-42) и чтение версии 1. */
class SubscriptionCodecTest {
    @Test
    fun inlineSourceIntervalAndCheckRoundTrip() {
        val items = listOf(
            Subscription(SubscriptionId("s1"), "Url", SubscriptionSource.Url(Secret("https://sub.example.com/t")), lastCheckedMillis = 42),
            Subscription(SubscriptionId("s2"), "Мои", SubscriptionSource.Inline(Secret("trojan://p@198.51.100.1:443#A")), updatePolicy = UpdatePolicy(null)),
            Subscription(SubscriptionId("s3"), "Daily", SubscriptionSource.Url(Secret("https://sub.example.com/u")), updatePolicy = UpdatePolicy(24 * 60)),
            Subscription(SubscriptionId("s4"), "Дом", SubscriptionSource.Url(Secret("https://sub.example.com/v")), nameByUser = true),
        )
        val state = SubscriptionsState(items, SubscriptionId("s2"))
        assertEquals(state, SubscriptionCodec.read(SubscriptionCodec.write(state)).valueOrNull())
    }

    @Test
    fun version2ReadsAsNameNotChosenByUser() {
        // До версии 3 признака не было: имя показывается, как показывалось, — название поставщика (D-53).
        val v2 = """{"format":"dppass.subscriptions","format_version":2,"items":[""" +
            """{"id":"s1","name":"Дом","url":"https://sub.example.com/t","binding":"user","revision_counter":0,"metadata":{"title":"Поставщик"}}]}"""
        val s = SubscriptionCodec.read(v2).valueOrNull()!!.items.single()
        assertFalse(s.nameByUser)
        assertEquals("Поставщик", s.displayName)
        assertIs<Outcome.Failure>(SubscriptionCodec.read(v2.replace("\"format_version\":2", "\"format_version\":6")), "версия новее — отказ")
    }

    @Test
    fun displayNameIsUsersChoiceOverProviderTitle() {
        val base = Subscription(SubscriptionId("s1"), "sub.example.com", SubscriptionSource.Url(Secret("https://sub.example.com/t")))
        assertEquals("sub.example.com", base.displayName, "ни имени пользователя, ни названия — имя по адресу")
        val titled = base.copy(metadata = SubscriptionMetadata(title = "Поставщик"))
        assertEquals("Поставщик", titled.displayName, "имя по умолчанию уступает названию поставщика")
        assertEquals("sub.example.com", titled.copy(metadata = SubscriptionMetadata(title = "  ")).displayName, "пустое название — не название")
        assertEquals("Мой", titled.copy(name = "Мой", nameByUser = true).displayName, "выбор пользователя поставщик не перебивает (D-11)")
    }

    @Test
    fun version1ReadsWithDefaults() {
        val v1 = """{"format":"dppass.subscriptions","format_version":1,"items":[""" +
            """{"id":"s1","name":"S","url":"https://sub.example.com/t","binding":"user","revision_counter":0,"metadata":{}}]}"""
        val s = SubscriptionCodec.read(v1).valueOrNull()!!.items.single()
        assertEquals(UpdatePolicy(), s.updatePolicy)
        assertNull(s.lastCheckedMillis)
        // Ровно один источник.
        val both = v1.replace("\"url\":\"https://sub.example.com/t\"", "\"url\":\"https://sub.example.com/t\",\"inline\":\"x\"")
        assertIs<Outcome.Failure>(SubscriptionCodec.read(both))
    }
}

/** Профиль маршрутизации поставщика (D-94): принимается рядом с серверами, не как директива. */
class ProviderProfileTest {
    private val clock = ManualClock(1000)
    private val links = "vless://$UUID1@203.0.113.11:443?security=tls&sni=a.example.com#A\ntrojan://p@198.51.100.2:443#B\n"
    private val passAll = ProfileFilter { ps, _ -> FilterResult(ps, emptyList()) }
    private val profileA = "happ://routing/onadd/" + Base64.getEncoder().encodeToString("""{"Name":"P","DirectSites":["example.ru"]}""".toByteArray())
    private val profileB = "happ://routing/onadd/" + Base64.getEncoder().encodeToString("""{"Name":"P","DirectSites":["example.org"]}""".toByteArray())

    private fun sub() = Subscription(SubscriptionId("sub1"), "Sub", SubscriptionSource.Url(Secret("https://sub.example.com/token123")))

    private fun fetcher(body: String, headers: Map<String, String> = emptyMap()) =
        SubscriptionFetcher { _, _ -> Outcome.Success(FetchedPayload(body.toByteArray(), headers, clock.nowMillis())) }

    private suspend fun ready(body: String, headers: Map<String, String> = emptyMap(), s: Subscription = sub()) =
        assertIs<UpdateResult.Ready>(SubscriptionUpdater(fetcher(body, headers), clock, "test").update(s, passAll))

    @Test
    fun headerProfileIsTakenNotIgnored() = runBlocking {
        val r = ready(links, mapOf("Routing" to profileA, "hide-settings" to "1"))
        assertEquals(profileA, r.candidate.providerProfile)
        val ignored = r.diagnostics.single { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED }.message
        assertTrue("hide-settings" in ignored && "routing" !in ignored, ignored)
        assertTrue(r.diagnostics.none { profileA in it.message }, "профиль не попадает в сообщения")
    }

    @Test
    fun otherProfileWithSameBodyIsNotUnchanged() = runBlocking {
        val first = ready(links, mapOf("routing" to profileA))
        val applied = first.candidate.subscription.recordSuccess(first.candidate.revision, first.candidate.metadata)
        val same = SubscriptionUpdater(fetcher(links, mapOf("routing" to profileA)), clock, "test").update(applied, passAll)
        assertIs<UpdateResult.Unchanged>(same, "тот же ответ — без изменений")
        val other = ready(links, mapOf("routing" to profileB), applied)
        assertEquals(profileB, other.candidate.providerProfile, "другой профиль при том же теле — новая ревизия")
        // Без заголовка сумма — та же, что до D-94: сохранённые ревизии не обновляются зря.
        val plain = ready(links)
        assertEquals(com.dpsmpx.dppass.core.Checksums.sha256(links.toByteArray()), plain.candidate.revision.checksum)
        assertNull(plain.candidate.providerProfile)
    }

    @Test
    fun bodyLinkIsNotAnEntryAndHeaderWins() = runBlocking {
        val body = "$profileA\ntuic://x@203.0.113.9:443#T\n$links"
        val r = ready(body)
        assertEquals(profileA, r.candidate.providerProfile)
        assertEquals(2, r.candidate.profiles.size)
        // Ссылка профиля номера записи не занимает: неподдержанная — первая запись тела.
        val skipped = r.diagnostics.single { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED }
        assertEquals("entry[0]", skipped.path)
        assertEquals(profileB, ready(body, mapOf("routing" to profileB)).candidate.providerProfile, "заголовок сильнее тела")
        assertEquals(profileB, ready("#routing: $profileB\n$links").candidate.providerProfile, "строка #routing: тела")
    }

    @Test
    fun tooLongProfileIsNotTaken() = runBlocking {
        val r = ready(links, mapOf("routing" to "x".repeat(ProviderProfile.MAX_CHARS + 1)))
        assertNull(r.candidate.providerProfile)
        assertTrue(r.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_METADATA_INVALID && it.message.startsWith("routing:") }, r.diagnostics.toString())
    }

    @Test
    fun newProfileKeepsPreviousForWhatChanged() {
        val a = sub().withProviderProfile(profileA, 10)
        assertEquals(ProviderProfile(profileA, 10), a.providerProfile)
        assertNull(a.previousProviderProfile)
        assertEquals(a, a.withProviderProfile(profileA, 20), "тот же профиль — без изменений, и время прежнее")
        assertEquals(a, a.withProviderProfile(null, 20), "нет в ответе — остаётся последний")
        val b = a.withProviderProfile(profileB, 30)
        assertEquals(ProviderProfile(profileB, 30), b.providerProfile)
        assertEquals(ProviderProfile(profileA, 10), b.previousProviderProfile)
    }

    @Test
    fun codecKeepsProfilesAndConsent() {
        val s = sub().withProviderProfile(profileA, 10).withProviderProfile(profileB, 30).copy(useProviderLists = true)
        val state = SubscriptionsState(listOf(s, sub().copy(id = SubscriptionId("sub2"))), null)
        val text = SubscriptionCodec.write(state)
        assertTrue("\"format_version\":5" in text)
        assertEquals(state, SubscriptionCodec.read(text).valueOrNull())
        // Версия 3 — без профиля и без согласия.
        val v3 = """{"format":"dppass.subscriptions","format_version":3,"items":[""" +
            """{"id":"s1","name":"S","url":"https://sub.example.com/t","binding":"user","revision_counter":0,"metadata":{}}]}"""
        val old = SubscriptionCodec.read(v3).valueOrNull()!!.items.single()
        assertNull(old.providerProfile)
        assertFalse(old.useProviderLists)
        val empty = text.replace(profileB, " ")
        assertIs<Outcome.Failure>(SubscriptionCodec.read(empty), "пустой профиль — порча")
    }
}

/** Маршрутизация и DNS поставщика из документа DPpass (D-98): предлагаются всегда, применяются — с привязкой. */
class ProviderPolicyBindingTest {
    private val clock = ManualClock(1000)
    private val passAll = ProfileFilter { ps, _ -> FilterResult(ps, emptyList()) }

    private fun sub(binding: RoutingBinding = RoutingBinding.USER_ROUTING) =
        Subscription(SubscriptionId("sub1"), "Sub", SubscriptionSource.Url(Secret("https://sub.example.com/token123")), binding = binding)

    /** Документ DPpass с одним правилом [rule] и сервером DNS [dns] — синтетический (TEST-NET, example). */
    private fun doc(rule: String = "ads-block", dns: String = "remote", profileCount: Int = 1): String {
        val profiles = (1..profileCount).joinToString(",") { i ->
            """
                {"id":"t$i","name":"T$i","server":"203.0.113.${9 + i}","port":443,
                 "protocol":{"type":"trojan","password":"test-password"},
                 "security":{"type":"tls","server_name":"t$i.example.com"}}
            """.trimIndent()
        }
        return """
            {"format":"dppass.config","format_version":2,
             "profiles":[$profiles],
             "routing":{"rules":[{"id":"$rule","action":"block","domain_suffix":["ads.example.com"]}]},
             "dns":{"servers":[{"id":"$dns","type":"https","url":"https://dns.example.net/dns-query","route":"tunnel"}],"default":"$dns"}}
        """.trimIndent()
    }

    private suspend fun update(body: String, s: Subscription) =
        SubscriptionUpdater(SubscriptionFetcher { _, _ -> Outcome.Success(FetchedPayload(body.toByteArray(), emptyMap(), clock.nowMillis())) }, clock, "test")
            .update(s, passAll)

    @Test
    fun documentOffersPolicyEvenWithoutBinding() = runBlocking<Unit> {
        val r = assertIs<UpdateResult.Ready>(update(doc(), sub()))
        assertTrue(r.candidate.offersPolicy, "предлагается — по нему окно у подписки")
        assertNull(r.candidate.providerRouting, "без привязки не применяется")
        assertNull(r.candidate.providerDns)
        val note = r.diagnostics.single { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED }.message
        assertTrue("Маршрутизация поставщика" in note, "куда идти, чтобы включить: $note")
        val bound = assertIs<UpdateResult.Ready>(update(doc(), sub(RoutingBinding.PROVIDER_ROUTING)))
        assertEquals("ads-block", bound.candidate.providerRouting?.rules?.single()?.id?.value)
        assertEquals("remote", bound.candidate.providerDns?.defaultServerId)
        assertTrue(bound.diagnostics.none { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED })
        val links = "trojan://p@198.51.100.2:443#B\n"
        assertFalse(assertIs<UpdateResult.Ready>(update(links, sub())).candidate.offersPolicy, "ссылки — не документ")
    }

    @Test
    fun nativeDocumentLimitRejectsWholeConfigurationInPlainAndBase64() {
        val bytes = doc(profileCount = 2).toByteArray()
        for (encoded in listOf(bytes, Base64.getEncoder().encode(bytes))) {
            val exact = PayloadDecoder.decode(encoded, "s", 2).valueOrNull()!!
            assertEquals(listOf("profiles[0]", "profiles[1]"), exact.paths)
            assertEquals("ads-block", exact.providerRouting?.rules?.single()?.id?.value)
            assertEquals("remote", exact.providerDns?.defaultServerId)
            for (limit in listOf(0, 1)) {
                val failure = assertIs<Outcome.Failure>(PayloadDecoder.decode(encoded, "s", limit))
                assertEquals(DiagCode.LIMIT_EXCEEDED, failure.errors.single().code)
                assertFalse(failure.diagnostics.joinToString { it.render() }.contains("test-password"))
            }
        }
    }

    @Test
    fun nativeDocumentOverBudgetPreservesAcceptedRevisionAndDoesNotFilter() = runBlocking<Unit> {
        val initial = sub(RoutingBinding.PROVIDER_ROUTING).copy(fetchPolicy = FetchPolicy(maxEntries = 1))
        val ready = assertIs<UpdateResult.Ready>(update(doc(), initial)).candidate
        val accepted = ready.subscription.recordSuccess(ready.revision, ready.metadata)
        val updater = SubscriptionUpdater(
            SubscriptionFetcher { _, _ ->
                Outcome.Success(FetchedPayload(doc(profileCount = 2).toByteArray(), emptyMap(), clock.nowMillis()))
            },
            clock,
            "test",
        )
        val result = assertIs<UpdateResult.Failed>(
            updater.update(accepted, ProfileFilter { _, _ -> error("must not filter rejected document") }),
        )
        assertEquals(accepted.lastSuccessful, result.subscription.lastSuccessful)
        assertEquals(accepted.metadata, result.subscription.metadata)
        assertEquals(accepted.revisionCounter, result.subscription.revisionCounter)
        assertEquals(DiagCode.LIMIT_EXCEEDED, result.subscription.lastFailed?.reason?.code)
    }

    @Test
    fun layerIdsInBoundDocumentAreRefusedWithPath() = runBlocking<Unit> {
        val rule = assertIs<UpdateResult.Failed>(update(doc(rule = "own-direct-sites"), sub(RoutingBinding.PROVIDER_ROUTING)))
        val e = rule.subscription.lastFailed!!.reason
        assertEquals(DiagCode.ID_DUPLICATE, e.code)
        val first = rule.diagnostics.last()
        assertEquals("$.routing.rules[0].id", first.path)
        val dns = assertIs<UpdateResult.Failed>(update(doc(dns = "own-local"), sub(RoutingBinding.PROVIDER_ROUTING)))
        assertEquals("$.dns.servers[0].id", dns.diagnostics.last().path)
        assertNull(dns.subscription.lastSuccessful, "ревизия не принята")
        // Без привязки правила поставщика не применяются — и не мешают.
        assertIs<UpdateResult.Ready>(update(doc(rule = "provider-proxy-ip"), sub()))
    }

    @Test
    fun codecKeepsOfferAndReadsV4WithoutIt() {
        val s = sub(RoutingBinding.PROVIDER_ROUTING).copy(providerPolicyOffered = true)
        val text = SubscriptionCodec.write(SubscriptionsState(listOf(s), s.id))
        assertEquals(s, SubscriptionCodec.read(text).valueOrNull()?.items?.single())
        val v4 = """{"format":"dppass.subscriptions","format_version":4,"items":[""" +
            """{"id":"s1","name":"S","url":"https://sub.example.com/t","binding":"provider","revision_counter":0,"metadata":{}}]}"""
        val old = SubscriptionCodec.read(v4).valueOrNull()!!.items.single()
        assertEquals(RoutingBinding.PROVIDER_ROUTING, old.binding)
        assertFalse(old.providerPolicyOffered, "версия 4 — «не присылал», пока подписка не обновится")
    }
}

/** Предел записей подписки (docs/PERFORMANCE_BUDGET.md, §2): лишние не читаются, и это видно. */
class PayloadLimitsTest {
    private fun links(n: Int) = (1..n).joinToString("\n") { i ->
        "trojan://test-password-$i@203.0.113.${i % 250 + 1}:443?security=tls&sni=t$i.example.com#T$i"
    }

    @Test
    fun entriesUpToLimitAreReadTheRestAreSkippedLoudly() {
        val max = FetchPolicy().maxEntries
        assertEquals(1000, max, "как в PERFORMANCE_BUDGET §2")
        val exact = PayloadDecoder.decode(links(max).toByteArray(), "s", max).valueOrNull()!!
        assertEquals(max, exact.profiles.size)
        val over = PayloadDecoder.decode(links(max + 5).toByteArray(), "s", max)
        assertEquals(max, over.valueOrNull()!!.profiles.size)
        val skipped = over.diagnostics.single { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED }
        assertTrue("$max" in skipped.message, skipped.message)
        assertFalse(skipped.isError)
    }
}

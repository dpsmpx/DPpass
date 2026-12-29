package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.Hysteria2Backend
import com.dpsmpx.dppass.config.ProtocolKind
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.ProtocolSupportCatalog
import com.dpsmpx.dppass.engine.XrayUdpMode
import com.dpsmpx.dppass.engine.v2fly.ComparisonPlan
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.subscriptions.PayloadDecoder
import com.dpsmpx.dppass.subscriptions.ShareLinkParser
import java.net.URI
import java.util.Base64

/** Только встроенные примеры для валидации. Не сохраняем профили и не запускаем соединения. */
internal object SelfTestProfiles {
    private const val ID = "00000000-0000-4000-8000-000000000001"
    private const val VLESS = "vless://$ID@192.0.2.1:443?security=tls&sni=proxy.example.test"
    private val httpsProxy = URI("https-proxy", "test:$ID", "192.0.2.1", 443, null, "sni=proxy.example.test&alpn=h2", null).toASCIIString()
    private val key = Base64.getEncoder().encodeToString(ByteArray(32) { it.toByte() })
    val wireGuard = "[Interface] # synthetic\nPrivateKey = $key\nAddress = 10.8.0.2/32\nAddress = fd00::2/128\n" +
        "[Peer]\nPublicKey = $key\nPresharedKey = $key\nAllowedIPs = 0.0.0.0/0\nAllowedIPs = ::/0\nEndpoint = [2001:db8::1]:51820"

    class Sample(
        val check: String,
        val kind: ProtocolKind,
        val input: String,
        val udp: XrayUdpMode = XrayUdpMode.SERVER_DEPENDENT,
        val hysteria: Hysteria2Backend? = null,
    )

    val samples = listOf(
        Sample("vless_xhttp", ProtocolKind.VLESS, "$VLESS&type=xhttp&path=%2Fx&mode=packet-up"),
        Sample("vless_grpc", ProtocolKind.VLESS, "$VLESS&type=grpc&serviceName=test"),
        Sample("vless_vision", ProtocolKind.VLESS, "$VLESS&flow=xtls-rprx-vision", XrayUdpMode.VISION_NO_443),
        Sample("vless_vision_udp443", ProtocolKind.VLESS, "$VLESS&flow=xtls-rprx-vision-udp443", XrayUdpMode.VISION_ALLOW_443),
        Sample(
            "vmess_singbox", ProtocolKind.VMESS,
            """{"outbounds":[{"type":"vmess","server":"proxy.example.test","server_port":443,
                "uuid":"$ID","security":"auto","tls":{"enabled":true}}]}""",
        ),
        Sample(
            "trojan_clash", ProtocolKind.TROJAN,
            "proxies:\n  - {name: T, type: trojan, server: 192.0.2.1, port: 443, password: test-password, sni: proxy.example.test}",
        ),
        Sample(
            "shadowsocks_xray", ProtocolKind.SHADOWSOCKS,
            """{"outbounds":[{"protocol":"shadowsocks","settings":{"address":"192.0.2.1","port":8388,
                "method":"aes-256-gcm","password":"test-password"}}]}""",
        ),
        Sample(
            "shadowsocks_2022", ProtocolKind.SHADOWSOCKS,
            """{"version":1,"servers":[{"id":"$ID","remarks":"test","server":"2001:db8::5","server_port":8388,
                "method":"2022-blake3-aes-256-gcm","password":"$key"}]}""",
        ),
        Sample(
            "hysteria2", ProtocolKind.HYSTERIA2, "hysteria2://test-password@192.0.2.1:443/?sni=proxy.example.test",
            hysteria = Hysteria2Backend.XRAY,
        ),
        Sample(
            "hysteria2_upstream", ProtocolKind.HYSTERIA2, "hy2://test-password@[2001:db8::5]:443?sni=proxy.example.test&dppass_backend=upstream",
            hysteria = Hysteria2Backend.UPSTREAM,
        ),
        Sample("wireguard_conf", ProtocolKind.WIREGUARD, wireGuard),
        Sample("socks4", ProtocolKind.SOCKS4, "socks4://192.0.2.1:1080", XrayUdpMode.TCP_ONLY),
        Sample("socks4a", ProtocolKind.SOCKS4A, "socks4a://test@192.0.2.1:1080", XrayUdpMode.TCP_ONLY),
        Sample("socks5", ProtocolKind.SOCKS5, "socks5://192.0.2.1:1080", XrayUdpMode.SOCKS_ASSOCIATE),
        Sample(
            "socks5_singbox", ProtocolKind.SOCKS5,
            """{"type":"socks","server":"2001:db8::1","server_port":1080,"version":"5",
                "username":"test","password":"test-password","udp_over_tcp":false}""",
            XrayUdpMode.SOCKS_ASSOCIATE,
        ),
        Sample("http_proxy", ProtocolKind.HTTP_PROXY, "http-proxy://192.0.2.1:8080", XrayUdpMode.TCP_ONLY),
        Sample("https_proxy", ProtocolKind.HTTPS_PROXY, httpsProxy, XrayUdpMode.TCP_ONLY),
    )

    fun rejectsInsecureTls(): Boolean = ShareLinkParser.parse("$httpsProxy&insecure=1", "test")
        .errors.any { it.code == DiagCode.INSECURE_TLS_REJECTED }

    fun compile(sample: Sample, template: ConfigIr): CompiledConfig? {
        val decoded = PayloadDecoder.decode(sample.input.toByteArray(), "test", 1).valueOrNull() ?: return null
        val profile = decoded.profiles.singleOrNull()?.takeIf { it.protocol.kind == sample.kind } ?: return null
        if (ProtocolSupportCatalog.xrayUdp(profile.protocol) != sample.udp) return null
        if ((profile.protocol as? ProtocolSpec.Hysteria2)?.backend != sample.hysteria) return null
        return XrayCompiler().compile(template.copy(profiles = listOf(profile)), CompilePlan(profile.id, withTun = true)).valueOrNull()
    }

    // Только для .v2fly. Проверяем компилятор сравнения без запроса TUN и запуска worker.
    // Штатный шаблон с DoH через туннель должен быть отклонён, DNS по UDP допустим.
    fun comparisonPlan(template: ConfigIr): Boolean {
        val profile = ShareLinkParser.parse("vmess://$ID@192.0.2.1:443?security=tls&sni=proxy.example.test", "test").valueOrNull() ?: return false
        val request = CompilePlan(profile.id, withTun = true)
        val ir = template.copy(profiles = listOf(profile))
        val denied = ComparisonPlan.prepare(ir, request)
        if (denied.errors.none { it.code == DiagCode.CAPABILITY_FEATURE_UNSUPPORTED && it.path == "$.dns.servers[0]" }) return false
        val endpoint = Endpoint(Host.parse("192.0.2.53") ?: return false, 53)
        val dns = DnsPolicy(listOf(DnsServer("remote", DnsTransport.Udp(endpoint), DnsRoute.TUNNEL)), "remote")
        return ComparisonPlan.prepare(ir.copy(dns = dns), request).isSuccess
    }
}

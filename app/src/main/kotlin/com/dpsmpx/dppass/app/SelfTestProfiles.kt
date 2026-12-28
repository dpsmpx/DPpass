package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ProtocolKind
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.xray.XrayCompiler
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
    val wireGuard = "[Interface] # synthetic\nPrivateKey = $key\nAddress = 10.8.0.2/32\n" +
        "[Peer]\nPublicKey = $key\nAllowedIPs = 0.0.0.0/0\nEndpoint = [2001:db8::1]:51820"

    class Sample(val check: String, val kind: ProtocolKind, val input: String)

    val samples = listOf(
        Sample("vless_xhttp", ProtocolKind.VLESS, "$VLESS&type=xhttp&path=%2Fx&mode=packet-up"),
        Sample("vless_grpc", ProtocolKind.VLESS, "$VLESS&type=grpc&serviceName=test"),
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
        Sample("hysteria2", ProtocolKind.HYSTERIA2, "hysteria2://test-password@192.0.2.1:443/?sni=proxy.example.test"),
        Sample("wireguard_conf", ProtocolKind.WIREGUARD, wireGuard),
        Sample("socks4", ProtocolKind.SOCKS4, "socks4://192.0.2.1:1080"),
        Sample("socks5", ProtocolKind.SOCKS5, "socks5://192.0.2.1:1080"),
        Sample("http_proxy", ProtocolKind.HTTP_PROXY, "http-proxy://192.0.2.1:8080"),
        Sample("https_proxy", ProtocolKind.HTTPS_PROXY, httpsProxy),
    )

    fun rejectsInsecureTls(): Boolean = ShareLinkParser.parse("$httpsProxy&insecure=1", "test")
        .errors.any { it.code == DiagCode.INSECURE_TLS_REJECTED }

    fun compile(sample: Sample, template: ConfigIr): CompiledConfig? {
        val decoded = PayloadDecoder.decode(sample.input.toByteArray(), "test", 1).valueOrNull() ?: return null
        val profile = decoded.profiles.singleOrNull()?.takeIf { it.protocol.kind == sample.kind } ?: return null
        return XrayCompiler().compile(template.copy(profiles = listOf(profile)), CompilePlan(profile.id, withTun = true)).valueOrNull()
    }
}

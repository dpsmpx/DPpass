package com.dpsmpx.dppass.engine

import com.dpsmpx.dppass.config.ProtocolKind
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.VlessFlow
import com.dpsmpx.dppass.engine.xray.XrayBackend

/** B1: возможности реализации, не результат подключения к конкретному серверу. */
enum class ImportDialect(val label: String) {
    URI("URI"),
    X_RAY("Xray JSON"),
    SING_BOX("sing-box JSON"),
    CLASH("Clash/Mihomo YAML/JSON"),
    SIP008("Shadowsocks SIP008 JSON"),
    WG_CONF("WireGuard CONF"),
    DP_PASS("DPpass JSON"),
}

enum class UdpSupport { CAPABLE, CONDITIONAL, TCP_ONLY, UNAVAILABLE }

/** Outbound limits of the selected Xray profile, independent of the outer transport. */
enum class XrayUdpMode { SERVER_DEPENDENT, SOCKS_ASSOCIATE, TCP_ONLY, VISION_NO_443, VISION_ALLOW_443, UNAVAILABLE }

enum class ProtocolAvailability { PARTIAL, UNAVAILABLE }

data class ProtocolSupportRow(
    val name: String,
    val kind: ProtocolKind?,
    val imports: Set<ImportDialect>,
    val udp: UdpSupport,
) {
    val availability: ProtocolAvailability
        get() = if (kind in XrayBackend.CAPABILITIES.protocols) ProtocolAvailability.PARTIAL else ProtocolAvailability.UNAVAILABLE
}

/**
 * Перечень B1. Форматы здесь — только подмножества, которые переводятся
 * в IR; сама матрица ядра не означает поддержку любой комбинации полей.
 * Обёртка Base64 не является отдельным протоколом или диалектом.
 */
object ProtocolSupportCatalog {
    fun xrayUdp(protocol: ProtocolSpec): XrayUdpMode {
        val row = rows.singleOrNull { it.kind == protocol.kind } ?: return XrayUdpMode.UNAVAILABLE
        if (row.availability == ProtocolAvailability.UNAVAILABLE) return XrayUdpMode.UNAVAILABLE
        return when (row.udp) {
            UdpSupport.TCP_ONLY -> XrayUdpMode.TCP_ONLY
            UdpSupport.CAPABLE -> XrayUdpMode.SERVER_DEPENDENT
            UdpSupport.UNAVAILABLE -> XrayUdpMode.UNAVAILABLE
            UdpSupport.CONDITIONAL -> when (protocol) {
                is ProtocolSpec.Vless -> when (protocol.flow) {
                    VlessFlow.NONE -> XrayUdpMode.SERVER_DEPENDENT
                    VlessFlow.VISION -> XrayUdpMode.VISION_NO_443
                    VlessFlow.VISION_UDP443 -> XrayUdpMode.VISION_ALLOW_443
                }
                else -> when (protocol.kind) {
                    ProtocolKind.SOCKS, ProtocolKind.SOCKS5 -> XrayUdpMode.SOCKS_ASSOCIATE
                    else -> XrayUdpMode.UNAVAILABLE
                }
            }
        }
    }

    private val standard = setOf(ImportDialect.URI, ImportDialect.X_RAY, ImportDialect.SING_BOX, ImportDialect.CLASH, ImportDialect.DP_PASS)
    private val native = setOf(ImportDialect.DP_PASS)

    val rows: List<ProtocolSupportRow> = listOf(
        ProtocolSupportRow("VLESS / REALITY / Vision", ProtocolKind.VLESS, standard, UdpSupport.CONDITIONAL),
        ProtocolSupportRow("VMess AEAD + TLS", ProtocolKind.VMESS, standard, UdpSupport.CAPABLE),
        ProtocolSupportRow("Trojan", ProtocolKind.TROJAN, standard, UdpSupport.CAPABLE),
        ProtocolSupportRow("Shadowsocks AEAD / SS-2022", ProtocolKind.SHADOWSOCKS, standard + ImportDialect.SIP008, UdpSupport.CAPABLE),
        ProtocolSupportRow("Hysteria 2", ProtocolKind.HYSTERIA2, standard, UdpSupport.CAPABLE),
        ProtocolSupportRow("WireGuard", ProtocolKind.WIREGUARD, standard - ImportDialect.URI + ImportDialect.WG_CONF, UdpSupport.CAPABLE),
        ProtocolSupportRow("SOCKS5", ProtocolKind.SOCKS5, standard, UdpSupport.CONDITIONAL),
        ProtocolSupportRow("SOCKS (D-55)", ProtocolKind.SOCKS, native, UdpSupport.CONDITIONAL),
        ProtocolSupportRow("HTTP CONNECT", ProtocolKind.HTTP_PROXY, standard, UdpSupport.TCP_ONLY),
        ProtocolSupportRow("HTTPS CONNECT", ProtocolKind.HTTPS_PROXY, standard, UdpSupport.TCP_ONLY),
        ProtocolSupportRow("SOCKS4", ProtocolKind.SOCKS4, native + setOf(ImportDialect.URI, ImportDialect.SING_BOX), UdpSupport.TCP_ONLY),
        ProtocolSupportRow("SOCKS4a", ProtocolKind.SOCKS4A, native + setOf(ImportDialect.URI, ImportDialect.SING_BOX), UdpSupport.TCP_ONLY),
        ProtocolSupportRow("AmneziaWG", null, emptySet(), UdpSupport.UNAVAILABLE),
        ProtocolSupportRow("OpenVPN", null, emptySet(), UdpSupport.UNAVAILABLE),
        ProtocolSupportRow("TUIC", null, emptySet(), UdpSupport.UNAVAILABLE),
        ProtocolSupportRow("AnyTLS", null, emptySet(), UdpSupport.UNAVAILABLE),
        ProtocolSupportRow("NaiveProxy", null, emptySet(), UdpSupport.UNAVAILABLE),
    )
}

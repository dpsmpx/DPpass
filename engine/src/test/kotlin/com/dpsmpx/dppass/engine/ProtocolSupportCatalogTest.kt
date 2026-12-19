package com.dpsmpx.dppass.engine

import com.dpsmpx.dppass.config.PlainProxyKind
import com.dpsmpx.dppass.config.ProtocolKind
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.VlessFlow
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.XrayBackend
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ProtocolSupportCatalogTest {
    @Test
    fun coversEveryImplementedProtocolExactlyOnce() {
        val rows = ProtocolSupportCatalog.rows
        val implemented = rows.mapNotNull { it.kind }
        assertEquals(ProtocolKind.entries.toSet(), implemented.toSet())
        assertEquals(implemented.size, implemented.distinct().size)
        assertEquals(XrayBackend.CAPABILITIES.protocols, rows.filter { it.availability == ProtocolAvailability.PARTIAL }.mapNotNull { it.kind }.toSet())
        assertEquals(rows.size, rows.map { it.name }.distinct().size)
    }

    @Test
    fun unimplementedProtocolsNeverPromiseImportOrUdp() {
        for (row in ProtocolSupportCatalog.rows.filter { it.kind == null }) {
            assertEquals(ProtocolAvailability.UNAVAILABLE, row.availability)
            assertTrue(row.imports.isEmpty())
            assertEquals(UdpSupport.UNAVAILABLE, row.udp)
        }
    }

    @Test
    fun wireGuardAndProxyLimitsAreExplicit() {
        fun row(kind: ProtocolKind) = ProtocolSupportCatalog.rows.single { it.kind == kind }
        val wg = row(ProtocolKind.WIREGUARD)
        assertTrue(setOf(ImportDialect.X_RAY, ImportDialect.SING_BOX, ImportDialect.CLASH, ImportDialect.WG_CONF).all { it in wg.imports })
        assertFalse(ImportDialect.URI in wg.imports)
        assertEquals(UdpSupport.CONDITIONAL, row(ProtocolKind.VLESS).udp)
        assertEquals(UdpSupport.CONDITIONAL, row(ProtocolKind.SOCKS5).udp)
        assertEquals(UdpSupport.TCP_ONLY, row(ProtocolKind.HTTP_PROXY).udp)
        assertEquals(UdpSupport.TCP_ONLY, row(ProtocolKind.HTTPS_PROXY).udp)
        for (kind in listOf(ProtocolKind.SOCKS4, ProtocolKind.SOCKS4A)) {
            assertEquals(UdpSupport.TCP_ONLY, row(kind).udp)
            assertEquals(setOf(ImportDialect.URI, ImportDialect.DP_PASS, ImportDialect.SING_BOX), row(kind).imports)
        }
    }

    @Test
    fun visionOnlyAllowsUdp443WithExplicitFlow() {
        val id = Secret("00000000-0000-4000-8000-000000000022")
        fun mode(flow: VlessFlow) = ProtocolSupportCatalog.xrayUdp(ProtocolSpec.Vless(id, flow))
        assertEquals(XrayUdpMode.SERVER_DEPENDENT, mode(VlessFlow.NONE))
        assertEquals(XrayUdpMode.VISION_NO_443, mode(VlessFlow.VISION))
        assertEquals(XrayUdpMode.VISION_ALLOW_443, mode(VlessFlow.VISION_UDP443))
    }

    @Test
    fun tcpTransportAloneDoesNotDecideApplicationUdp() {
        val key = Secret("fixture")
        for (kind in PlainProxyKind.entries) {
            val expected = if (kind == PlainProxyKind.SOCKS5) XrayUdpMode.SOCKS_ASSOCIATE else XrayUdpMode.TCP_ONLY
            assertEquals(expected, ProtocolSupportCatalog.xrayUdp(ProtocolSpec.PlainProxy(kind)))
        }
        assertEquals(XrayUdpMode.SOCKS_ASSOCIATE, ProtocolSupportCatalog.xrayUdp(ProtocolSpec.Socks(key, key)))
        assertEquals(XrayUdpMode.TCP_ONLY, ProtocolSupportCatalog.xrayUdp(ProtocolSpec.HttpsProxy(key, key)))
        assertEquals(XrayUdpMode.SERVER_DEPENDENT, ProtocolSupportCatalog.xrayUdp(ProtocolSpec.Trojan(key)))
        assertEquals(XrayUdpMode.SERVER_DEPENDENT, ProtocolSupportCatalog.xrayUdp(ProtocolSpec.Vmess(key)))
    }
}

package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.TransportSpec
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class WireGuardImportTest {
    private val key = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
    private val conf = """
        [Interface]
        PrivateKey = $key
        Address = 10.8.0.2/32
        DNS = 10.8.0.1
        [Peer]
        PublicKey = $key
        AllowedIPs = 0.0.0.0/0
        Endpoint = example.com:51820
        PersistentKeepalive = 25
    """.trimIndent()

    @Test
    fun confAndXrayJsonKeepSameIdentity() {
        val p = PayloadDecoder.decode(conf.toByteArray(), "s", 10).valueOrNull()!!.profiles.single()
        assertEquals(TransportSpec.Native, p.transport)
        assertEquals(25, assertIs<ProtocolSpec.WireGuard>(p.protocol).keepalive)
        val json = """
            {"outbounds":[{"protocol":"wireguard","settings":{"secretKey":"$key","address":["10.8.0.2/32"],"peers":[{"publicKey":"$key",
            "endpoint":"example.com:51820","allowedIPs":["0.0.0.0/0"],"keepAlive":25}],"remoteDNS":["10.8.0.1"]}}]}
        """.trimIndent()
        assertEquals(p.id, PayloadDecoder.decode(json.toByteArray(), "s", 10).valueOrNull()!!.profiles.single().id)
        assertEquals(p, PayloadDecoder.decode(Base64.getEncoder().encode(conf.toByteArray()), "s", 10).valueOrNull()!!.profiles.single())
        assertFalse(key in p.toString())
    }

    @Test
    fun refusesScriptsPartialRoutesDuplicatePeerAndAmnezia() {
        val unsupportedProfiles = listOf(
            conf.replace("[Peer]", "PostUp = echo synthetic\n[Peer]"), conf.replace("0.0.0.0/0", "10.0.0.0/8"),
            conf + "\n[Peer]", conf.replace("[Peer]", "Jc = 4\n[Peer]"),
        )
        for (text in unsupportedProfiles) {
            val result = PayloadDecoder.decode(text.toByteArray(), "s", 10)
            assertFalse(result.isSuccess)
            assertTrue(result.diagnostics.none { key in it.message })
        }
    }
}

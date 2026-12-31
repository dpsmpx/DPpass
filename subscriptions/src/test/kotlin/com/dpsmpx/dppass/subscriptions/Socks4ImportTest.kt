package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.PlainProxyKind
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

class Socks4ImportTest {
    @Test
    fun variantsAndOptionalUserIdArePreserved() {
        for (kind in listOf(PlainProxyKind.SOCKS4, PlainProxyKind.SOCKS4A)) {
            val p = ShareLinkParser.parse("${kind.wire}://test%20user@192.0.2.1:1080#Test", "s").valueOrNull()!!
            val proxy = assertIs<ProtocolSpec.PlainProxy>(p.protocol)
            assertEquals(kind, proxy.variant)
            assertEquals(Secret("test user"), proxy.user)
            assertNull(proxy.password)
            val noUser = ShareLinkParser.parse("${kind.wire}://[2001:db8::1]:1080", "s").valueOrNull()!!
            assertNull(assertIs<ProtocolSpec.PlainProxy>(noUser.protocol).user)
        }
    }

    @Test
    fun singBoxVersionsPreserveIdentityAndTcpOnlySemantics() {
        for (kind in listOf(PlainProxyKind.SOCKS4, PlainProxyKind.SOCKS4A)) {
            val version = if (kind == PlainProxyKind.SOCKS4) "4" else "4a"
            val json = """{"outbounds":[{"type":"socks","tag":"Test","server":"192.0.2.1","server_port":1080,
                "version":"$version","username":"test user","network":"tcp","udp_over_tcp":false}]}"""
            val result = PayloadDecoder.decode(json.toByteArray(), "s", 10).valueOrNull()!!
            val p = result.profiles.single()
            val expected = ShareLinkParser.parse("${kind.wire}://test%20user@192.0.2.1:1080#Test", "s").valueOrNull()!!
            assertEquals(expected.id, p.id)
            assertEquals(kind, assertIs<ProtocolSpec.PlainProxy>(p.protocol).variant)
            assertEquals(Secret("test user"), assertIs<ProtocolSpec.PlainProxy>(p.protocol).user)
            assertNull(assertIs<ProtocolSpec.PlainProxy>(p.protocol).password)
            val bare = json.replace(""","username":"test user","network":"tcp","udp_over_tcp":false""", "")
            assertNull(
                assertIs<ProtocolSpec.PlainProxy>(
                    PayloadDecoder.decode(bare.toByteArray(), "s", 10)
                        .valueOrNull()!!.profiles.single().protocol,
                ).user,
            )
        }
    }

    @Test
    fun singBoxRejectsUnrepresentableOptionsWithoutDroppingOtherProfiles() {
        val valid = """{"type":"socks","server":"192.0.2.1","server_port":1080,"version":"4a"}"""
        for (extra in listOf(
            """"password":"secret-value"""",
            """"network":"udp"""",
            """"udp_over_tcp":true""",
            """"udp_over_tcp":{"enabled":true}""",
            """"inner_domain_resolver":"custom"""",
            """"detour":"chain"""",
            """"username":"bad\u0000id"""",
        )) {
            val bad = valid.dropLast(1) + "," + extra + "}"
            val body = """{"outbounds":[$bad,$valid]}"""
            val result = assertIs<Outcome.Success<DecodedPayload>>(PayloadDecoder.decode(body.toByteArray(), "s", 10))
            assertEquals(1, result.value.profiles.size)
            assertTrue(result.diagnostics.any { it.path == "outbounds[0]" })
            assertFalse(result.diagnostics.toString().contains("secret-value"))
        }
        val domain = valid.replace("192.0.2.1", "proxy.example.test")
        assertTrue(
            PayloadDecoder.decode("""{"outbounds":[$domain]}""".toByteArray(), "s", 10)
                .valueOrNull()?.profiles.orEmpty().isEmpty(),
        )
    }

    @Test
    fun base64AndMixedDocumentsKeepPathsAndDoNotApplyProviderRouting() {
        val json = """[{"outbounds":[{"type":"socks","server":"192.0.2.1","server_port":1080,"version":"4"}],
            "route":{"final":"direct"}},{"type":"socks","server":"192.0.2.2","server_port":1080,"version":"4a"}]"""
        val plain = PayloadDecoder.decode(json.toByteArray(), "s", 10).valueOrNull()!!
        val wrapped = PayloadDecoder.decode(Base64.getEncoder().encode(json.toByteArray()), "s", 10).valueOrNull()!!
        assertEquals(plain, wrapped)
        assertEquals(listOf("documents[0].outbounds[0]", "outbounds[1]"), plain.paths)
        assertEquals(
            listOf(PlainProxyKind.SOCKS4, PlainProxyKind.SOCKS4A),
            plain.profiles.map { assertIs<ProtocolSpec.PlainProxy>(it.protocol).variant },
        )
        assertNull(plain.providerRouting)
        assertNull(plain.providerDns)
    }

    @Test
    fun unsupportedParametersAndEndpointsAreRefused() {
        for (uri in listOf(
            "socks4://user:pass@192.0.2.1:1080",
            "socks4a://user%00x@192.0.2.1:1080",
            "socks4a://example.test:1080",
            "socks4://0.0.0.0:1080",
            "socks4a://192.0.2.1:1080?udp=true",
        )) {
            assertIs<Outcome.Failure>(ShareLinkParser.parse(uri, "s"))
        }
    }
}

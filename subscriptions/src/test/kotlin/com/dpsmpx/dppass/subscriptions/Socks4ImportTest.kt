package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.PlainProxyKind
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNull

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

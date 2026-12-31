package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.ServerlessPlan
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class NetworkComparisonTest {
    @Test fun connectedAloneIsNotProofOfTheRequestedMode() {
        val vpn = TunnelStatus.Connected(ServerlessPlan.PROFILE_ID, "VPN", 1L, localBackend = Zapret2Backend.VPN_SERVICE)
        val provider = TunnelStatus.Connected(ProfileId("sub-test"), "VPN", 2L)
        val root = TunnelStatus.Connected(ProfileId("root-test"), "ROOT", 3L, localBackend = Zapret2Backend.ROOT_SOCKET_AUTO)
        assertTrue(NetworkComparison.matches(vpn, NetworkComparison.Mode.VPN_AUTO))
        assertTrue(NetworkComparison.matches(provider, NetworkComparison.Mode.SUBSCRIPTION))
        assertTrue(NetworkComparison.matches(root, NetworkComparison.Mode.ROOT_AUTO))
        assertFalse(NetworkComparison.matches(vpn, NetworkComparison.Mode.SUBSCRIPTION))
        assertFalse(NetworkComparison.matches(provider, NetworkComparison.Mode.ROOT_AUTO))
        assertFalse(NetworkComparison.matches(root, NetworkComparison.Mode.DIRECT))
    }

    @Test fun htmlMustContainAServiceSpecificProof() {
        val challenge = "<html>/sorry/index</html>"
        val empty = "<html>200 OK</html>"
        assertEquals(NetworkComparison.Result.INCONCLUSIVE to "challenge", NetworkComparison.evaluateHtml("SEARCH", challenge))
        for (kind in listOf("SEARCH", "FEED", "COMMENTS")) {
            assertEquals(NetworkComparison.Result.INCONCLUSIVE, NetworkComparison.evaluateHtml(kind, empty).first)
        }
        val result = "<html><a href=\"https://example.com/\">Example Domain</a></html>"
        assertEquals(NetworkComparison.Result.PASS, NetworkComparison.evaluateHtml("SEARCH", result).first)
        assertEquals(NetworkComparison.Result.INCONCLUSIVE, NetworkComparison.evaluateHtml("COMMENTS", result).first)
    }
}

package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnServerBundleTest {
    @Test fun roleSeparationAndExactLiveRoster() {
        val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val a = PersonalVpnClientConfig.Assignment(server.publicKey, client.publicKey, 2, "192.168.1.12", 51820, "1.1.1.1")
        val roster = PersonalVpnRoster(server.publicKey, listOf(PersonalVpnPeer(client.publicKey, 2)))
        val token = Secret("A".repeat(42) + "E")
        val recovery = Secret("B".repeat(42) + "E")
        val password = "test-only-server-password".toCharArray()
        try {
            val text = assertNotNull(PersonalVpnServerBundle.seal(a, "https://relay.example.test", token, recovery, password).valueOrNull())
            val opened = assertNotNull(PersonalVpnServerBundle.open(text, password, roster).valueOrNull())
            assertEquals(a, opened.assignment)
            assertEquals(token.reveal(), opened.capability.reveal())
            assertEquals(recovery.reveal(), opened.recovery?.reveal())
            assertFalse(text.contains(token.reveal()))
            assertFalse(opened.toString().contains(token.reveal()))
            assertTrue(PersonalVpnClientBundle.open(text, password, client.publicKey, a.serverId) is Outcome.Failure)
            val clientText = assertNotNull(PersonalVpnClientBundle.seal(a, "https://relay.example.test", token, null, password).valueOrNull())
            assertTrue(PersonalVpnServerBundle.open(clientText, password, roster) is Outcome.Failure)
            val wrongSlot = roster.copy(peers = listOf(PersonalVpnPeer(client.publicKey, 3)))
            assertTrue(PersonalVpnServerBundle.open(text, password, wrongSlot) is Outcome.Failure)
            assertFalse(PersonalVpnServerBundle.matches(a, roster.copy(peers = emptyList())))
            assertFalse(PersonalVpnServerBundle.matches(a, roster.copy(peers = roster.peers + PersonalVpnPeer(server.publicKey, 3))))
            assertFalse(PersonalVpnServerBundle.matches(a, roster.copy(serverPublicKey = client.publicKey)))
            assertTrue(PersonalVpnServerBundle.matches(a, roster))
        } finally { password.fill(' ') }
    }
}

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

class PersonalVpnClientBundleTest {
    private val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val assignment = PersonalVpnClientConfig.Assignment(
        server.publicKey, client.publicKey,
        2, "192.168.1.12", 51820, "1.1.1.1",
    )
    private val token = Secret("A".repeat(42) + "E")
    private val recovery = Secret("B".repeat(42) + "E")
    private val origin = "https://relay.example.test"

    @Test fun encryptedClientOnlyTransferRequiresIndependentIdentity() {
        val password = "test-only-long-password".toCharArray()
        val wire = assertNotNull(PersonalVpnClientBundle.seal(assignment, origin, token, recovery, password).valueOrNull())
        assertFalse(wire.contains(token.reveal()))
        assertFalse(wire.contains(recovery.reveal()))
        assertFalse(wire.contains(client.publicKey))
        val preview = assertNotNull(PersonalVpnClientBundle.open(wire, password, client.publicKey, assignment.serverId).valueOrNull())
        assertEquals(assignment, preview.assignment)
        assertEquals(origin, preview.origin)
        assertEquals(token.reveal(), preview.capability.reveal())
        assertEquals(recovery.reveal(), preview.recovery?.reveal())
        assertFalse(preview.toString().contains(token.reveal()))
        assertTrue(PersonalVpnClientBundle.open(wire, password, server.publicKey, assignment.serverId) is Outcome.Failure)
        assertTrue(PersonalVpnClientBundle.open(wire, password, client.publicKey, "0".repeat(64)) is Outcome.Failure)
        assertTrue(PersonalVpnClientBundle.open(wire, "another-long-password".toCharArray(), client.publicKey, assignment.serverId) is Outcome.Failure)
        val at = wire.length / 2
        val changed = wire.replaceRange(at, at + 1, if (wire[at] == 'A') "B" else "A")
        assertTrue(PersonalVpnClientBundle.open(changed, password, client.publicKey, assignment.serverId) is Outcome.Failure)
        assertTrue(PersonalVpnClientBundle.open(wire + "=", password, client.publicKey, assignment.serverId) is Outcome.Failure)
        password.fill(' ')
    }

    @Test fun invalidCredentialsAndOriginAreRejectedBeforeEncryption() {
        val password = "test-only-long-password".toCharArray()
        assertTrue(PersonalVpnClientBundle.seal(assignment, "http://relay.example.test", token, recovery, password) is Outcome.Failure)
        assertTrue(PersonalVpnClientBundle.seal(assignment, origin, token, token, password) is Outcome.Failure)
        assertTrue(PersonalVpnClientBundle.seal(assignment, origin, Secret("invalid"), null, password) is Outcome.Failure)
        assertTrue(PersonalVpnClientBundle.open("x".repeat(8193), password, client.publicKey, assignment.serverId) is Outcome.Failure)
        password.fill(' ')
    }
}

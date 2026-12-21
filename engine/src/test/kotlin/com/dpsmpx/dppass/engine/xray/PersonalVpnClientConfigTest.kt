package com.dpsmpx.dppass.engine.xray

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnClientConfigTest {
    private val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val a = PersonalVpnClientConfig.Assignment(server.publicKey, client.publicKey, 2, "8.8.4.4", 51820, "1.1.1.1")

    @Test fun publicAssignmentRoundTripAndClientOnlyPrivateKey() {
        val encoded = assertNotNull(PersonalVpnClientConfig.encode(a).valueOrNull())
        assertFalse(encoded.contains(server.keyForCompiler()))
        assertFalse(encoded.contains(client.keyForCompiler()))
        assertEquals(a, PersonalVpnClientConfig.decode(encoded).valueOrNull())
        val document = assertNotNull(PersonalVpnClientConfig.compile(client, a, a.serverId).valueOrNull())
        val config = document.payload.reveal()
        assertTrue(config.contains("PrivateKey = ${client.keyForCompiler()}"))
        assertTrue(config.contains("PublicKey = ${server.publicKey}"))
        assertTrue(config.contains("Address = 10.214.128.2/32"))
        assertTrue(config.contains("AllowedIPs = 0.0.0.0/0, ::/0"))
        assertFalse(config.contains(server.keyForCompiler()))
        assertFalse(document.toString().contains(client.keyForCompiler()))
    }

    @Test fun explicitPrivateWifiEndpointAllowedButInnerNetworkIsNot() {
        val lan = a.copy(endpoint = "192.168.1.12")
        assertTrue(PersonalVpnClientConfig.encode(lan).isSuccess)
        assertTrue(PersonalVpnClientConfig.compile(client, lan, a.serverId).isSuccess)
        assertFalse(PersonalVpnClientConfig.encode(a.copy(endpoint = "10.214.128.1")).isSuccess)
    }

    @Test fun rejectMismatchedFingerprintAndClient() {
        assertFalse(PersonalVpnClientConfig.compile(server, a, a.serverId).isSuccess)
        assertFalse(PersonalVpnClientConfig.compile(client, a, "0".repeat(64)).isSuccess)
    }

    @Test fun rejectInvalidDraftAndUnknownFields() {
        for (invalid in listOf(
            a.copy(endpoint = "127.0.0.1"), a.copy(endpoint = "8.8.8.8\nPostUp = bad"), a.copy(port = 0),
            a.copy(dnsIpv4 = "192.168.1.1"), a.copy(slot = 1), a.copy(clientPublicKey = a.serverPublicKey),
        )) {
            assertFalse(PersonalVpnClientConfig.encode(invalid).isSuccess)
        }
        val text = assertNotNull(PersonalVpnClientConfig.encode(a).valueOrNull())
        assertFalse(PersonalVpnClientConfig.decode(text.dropLast(1) + ",\"private_key\":\"x\"}").isSuccess)
        assertFalse(PersonalVpnClientConfig.decode(text + "{}").isSuccess)
    }
}

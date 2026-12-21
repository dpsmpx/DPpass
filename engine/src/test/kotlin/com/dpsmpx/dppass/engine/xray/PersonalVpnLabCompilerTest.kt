package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.Secret
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnLabCompilerTest {
    @Test fun rfc7748AlicePublicKeyAndMismatch() {
        // Published RFC 7748 test vector, never a deployed key.
        val scalar = Secret("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a")
        val expected = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
        val identity = assertNotNull(PersonalVpnIdentity.restore(scalar, expected).valueOrNull())
        assertEquals(WireGuardKeys.canonical(expected), identity.publicKey)
        assertFalse(PersonalVpnIdentity.restore(scalar, "01".repeat(32)).isSuccess)
        assertFalse(identity.toString().contains(scalar.reveal()))
    }

    @Test fun generatedIdentityIsCanonicalAndRoundTrips() {
        val first = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val second = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        assertFalse(first.publicKey == second.publicKey)
        val restored = assertNotNull(PersonalVpnIdentity.restore(Secret(first.keyForCompiler()), first.publicKey).valueOrNull())
        assertEquals(first.publicKey, restored.publicKey)
    }

    @Test fun laboratoryOnlyLoopbackAndBlackhole() {
        val identity = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val key = assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey
        val document = assertNotNull(PersonalVpnLabCompiler.compile(identity, listOf(PersonalVpnLabCompiler.Peer(key, 2)), 51820).valueOrNull())
        val raw = document.payload.reveal()
        val root = Json.parse(raw) as JsonObject
        val inbound = (root["inbounds"] as JsonArray).items.single() as JsonObject
        assertEquals("127.0.0.1", (inbound["listen"] as JsonString).value)
        val settings = inbound["settings"] as JsonObject
        val peer = (settings["peers"] as JsonArray).items.single() as JsonObject
        assertEquals(listOf(JsonString("10.214.128.2/32")), (peer["allowedIPs"] as JsonArray).items)
        val outbound = (root["outbounds"] as JsonArray).items.single() as JsonObject
        assertEquals("blackhole", (outbound["protocol"] as JsonString).value)
        assertFalse(raw.contains("freedom"))
        assertFalse(document.toString().contains(identity.keyForCompiler()))
    }

    @Test fun rejectsEmptyDuplicateSelfAndInvalidPeerRecords() {
        val identity = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val key = assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey
        val other = assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey
        val p = PersonalVpnLabCompiler.Peer(key, 2)
        for (peers in listOf(
            emptyList(),
            listOf(p, p.copy(slot = 3)),
            listOf(p, PersonalVpnLabCompiler.Peer(other, 2)),
            listOf(p.copy(slot = 1)),
            listOf(p.copy(publicKey = identity.publicKey)),
            listOf(p.copy(publicKey = "invalid")),
        )) {
            assertFalse(PersonalVpnLabCompiler.compile(identity, peers, 51820).isSuccess)
        }
        assertFalse(PersonalVpnLabCompiler.compile(identity, listOf(p), 0).isSuccess)
        assertTrue(PersonalVpnLabCompiler.compile(identity, listOf(p), 51820).isSuccess)
    }
}

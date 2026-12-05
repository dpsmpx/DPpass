package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnLabPlanTest {
    @Test fun onlyMatchingIdentityCanCompileRoster() {
        val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val roster = PersonalVpnRoster(server.publicKey, listOf(PersonalVpnPeer(client.publicKey, 2)))
        assertTrue(PersonalVpnLabPlan.compile(server, roster, 51820).isSuccess)
        assertFalse(PersonalVpnLabPlan.compile(client, roster, 51820).isSuccess)
        assertFalse(PersonalVpnLabPlan.compile(server, roster.copy(peers = emptyList()), 51820).isSuccess)
    }
}

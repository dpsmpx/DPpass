package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnLabPlanTest {
    @Test fun protectedEgressRequiresMatchingIdentityAndExplicitTarget() {
        val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val roster = PersonalVpnRoster(server.publicKey, listOf(PersonalVpnPeer(client.publicKey, 2)))
        val target = PersonalVpnProtectedEgressCompiler.Target("8.8.8.8", 53, PersonalVpnProtectedEgressCompiler.Transport.UDP, dns = true)
        assertTrue(PersonalVpnLabPlan.compileProtected(server, roster, 51820, listOf(target)).isSuccess)
        assertFalse(PersonalVpnLabPlan.compileProtected(client, roster, 51820, listOf(target)).isSuccess)
        assertFalse(PersonalVpnLabPlan.compileProtected(server, roster, 51820, emptyList()).isSuccess)
    }

    @Test fun onlyMatchingIdentityCanCompileRoster() {
        val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val roster = PersonalVpnRoster(server.publicKey, listOf(PersonalVpnPeer(client.publicKey, 2)))
        assertTrue(PersonalVpnLabPlan.compile(server, roster, 51820).isSuccess)
        assertFalse(PersonalVpnLabPlan.compile(client, roster, 51820).isSuccess)
        assertFalse(PersonalVpnLabPlan.compile(server, roster.copy(peers = emptyList()), 51820).isSuccess)
    }
}

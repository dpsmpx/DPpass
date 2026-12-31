package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler.Target
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler.Transport
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class PersonalVpnProtectedEgressCompilerTest {
    private val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
    private val peer = PersonalVpnLabCompiler.Peer(assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey, 2)
    private fun compile(targets: List<Target>) = PersonalVpnProtectedEgressCompiler.compile(server, listOf(peer), 51820, targets)

    @Test fun lanAndExplicitPolicy() {
        val targets = assertNotNull(PersonalVpnProtectedEgressCompiler.parseAdditionalTargets("1.1.1.1:443/tcp\n8.8.8.8:443/udp").valueOrNull())
        assertEquals(2, targets.size)
        val doc = assertNotNull(PersonalVpnProtectedEgressCompiler.compile(server, listOf(peer), 51820, targets, "192.168.1.12").valueOrNull())
        val root = Json.parse(doc.payload.reveal()) as JsonObject
        assertEquals(JsonString("192.168.1.12"), root["listen_ipv4"])
        for (ip in listOf("0.0.0.0", "127.0.0.1", "8.8.8.8", "10.214.128.2", "::1")) {
            assertFalse(PersonalVpnProtectedEgressCompiler.compile(server, listOf(peer), 51820, targets, ip).isSuccess)
        }
        for (text in listOf("example.test:443/tcp", "192.168.1.1:443/tcp", "8.8.8.8:53/udp", "8.8.8.8:0443/tcp", "8.8.8.8:443/tcp\n8.8.8.8:443/tcp")) {
            assertFalse(PersonalVpnProtectedEgressCompiler.parseAdditionalTargets(text).isSuccess)
        }
    }

    @Test fun relayOnlyRequiresOnePeerAndLoopback() {
        val targets = listOf(Target("8.8.8.8", 53, Transport.UDP, dns = true))
        val doc = assertNotNull(PersonalVpnProtectedEgressCompiler.compile(server, listOf(peer), 51820, targets, relayOnly = true).valueOrNull())
        val root = Json.parse(doc.payload.reveal()) as JsonObject
        assertEquals(Json.num(3), root["version"])
        assertEquals(null, root["listen_ipv4"])
        val lab = root["lab"] as JsonObject
        val inbound = (lab["inbounds"] as JsonArray).items.single() as JsonObject
        assertEquals(JsonString("127.0.0.1"), inbound["listen"])
        val second = PersonalVpnLabCompiler.Peer(assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey, 3)
        assertFalse(PersonalVpnProtectedEgressCompiler.compile(server, listOf(peer, second), 51820, targets, relayOnly = true).isSuccess)
        assertFalse(PersonalVpnProtectedEgressCompiler.compile(server, listOf(peer), 51820, targets, "192.168.1.12", relayOnly = true).isSuccess)
    }

    @Test fun dualIngressRequiresOnePeerAndExactLanAddress() {
        val targets = listOf(Target("8.8.8.8", 53, Transport.UDP, dns = true))
        val doc = assertNotNull(
            PersonalVpnProtectedEgressCompiler.compile(
                server, listOf(peer), 51820,
                targets, "192.168.1.12", dualIngress = true,
            ).valueOrNull(),
        )
        val root = Json.parse(doc.payload.reveal()) as JsonObject
        assertEquals(Json.num(4), root["version"])
        assertEquals(JsonString("192.168.1.12"), root["listen_ipv4"])
        val lab = root["lab"] as JsonObject
        assertEquals(1, (lab["inbounds"] as JsonArray).items.size)
        val second = PersonalVpnLabCompiler.Peer(assertNotNull(PersonalVpnIdentity.generate().valueOrNull()).publicKey, 3)
        assertFalse(
            PersonalVpnProtectedEgressCompiler.compile(
                server, listOf(peer, second), 51820,
                targets, "192.168.1.12", dualIngress = true,
            ).isSuccess,
        )
        assertFalse(
            PersonalVpnProtectedEgressCompiler.compile(
                server, listOf(peer), 51820, targets,
                dualIngress = true,
            ).isSuccess,
        )
        assertFalse(
            PersonalVpnProtectedEgressCompiler.compile(
                server, listOf(peer), 51820, targets,
                "192.168.1.12", relayOnly = true, dualIngress = true,
            ).isSuccess,
        )
        assertFalse(
            PersonalVpnProtectedEgressCompiler.compile(
                server, listOf(peer), 51820, targets,
                "0.0.0.0", dualIngress = true,
            ).isSuccess,
        )
    }

    @Test fun exactPublicIpv4Only() {
        for (ip in listOf(
            "0.1.2.3", "10.214.128.3", "100.64.1.2", "127.0.0.1", "169.254.169.254",
            "172.16.1.1", "192.168.1.1", "192.0.2.10", "198.18.0.1", "224.0.0.1",
            "240.0.0.1", "::1", "::ffff:8.8.8.8", "example.test", "008.8.8.8", "8.8.8.256",
        )) {
            assertFalse(PersonalVpnProtectedEgressCompiler.isPublicIpv4(ip), ip)
        }
        for (ip in listOf("8.8.8.8", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.0")) {
            assertTrue(PersonalVpnProtectedEgressCompiler.isPublicIpv4(ip), ip)
        }
    }

    @Test fun rejectsUnapprovedDnsDuplicateAndExcess() {
        val dns = Target("8.8.8.8", 53, Transport.UDP, dns = true)
        assertTrue(compile(listOf(dns)).isSuccess)
        for (targets in listOf(
            emptyList(), listOf(dns, dns), listOf(dns.copy(dns = false)),
            listOf(dns.copy(port = 443)), listOf(dns.copy(port = 0)), listOf(dns.copy(port = 65536)),
            (1..33).map { Target("8.8.8.8", 10000 + it, Transport.TCP) },
        )) {
            assertFalse(compile(targets).isSuccess)
        }
    }

    @Test fun documentContainsOnlyTypedPolicyAndBlockedLab() {
        val doc = assertNotNull(
            compile(
                listOf(
                    Target("8.8.8.8", 53, Transport.UDP, dns = true),
                    Target("1.1.1.1", 443, Transport.TCP),
                ),
            ).valueOrNull(),
        )
        val raw = doc.payload.reveal()
        val root = Json.parse(raw) as JsonObject
        assertEquals(setOf("version", "lab", "targets"), root.fields.keys)
        val lab = root["lab"] as JsonObject
        val outbound = (lab["outbounds"] as JsonArray).items.single() as JsonObject
        assertEquals(JsonString("blackhole"), outbound["protocol"])
        val targets = (root["targets"] as JsonArray).items
        assertEquals(2, targets.size)
        assertEquals(JsonString("udp"), (targets.first() as JsonObject)["network"])
        assertFalse(raw.contains("freedom"))
        assertFalse(doc.toString().contains(server.keyForCompiler()))
    }
}

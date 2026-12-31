package com.dpsmpx.dppass.tests.integration

import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ConfigWriter
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.connection.EngineProfileFilter
import com.dpsmpx.dppass.connection.ImportClassifier
import com.dpsmpx.dppass.connection.ImportKind
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.xray.XrayBackend
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.subscriptions.InlineSubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.PayloadDecoder
import com.dpsmpx.dppass.subscriptions.Subscription
import com.dpsmpx.dppass.subscriptions.SubscriptionSource
import com.dpsmpx.dppass.subscriptions.SubscriptionUpdater
import com.dpsmpx.dppass.subscriptions.UpdateResult
import kotlinx.coroutines.runBlocking
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class WireGuardContractTest {
    private val base = ConfigLoader().load(
        File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText(),
    ).valueOrNull()!!.ir
    private val filter = EngineProfileFilter(XrayBackend.CAPABILITIES)
    private val clock = ManualClock(1000)
    private val updater = SubscriptionUpdater(InlineSubscriptionFetcher(clock), clock, "test")
    private val keys = (1..3).map { seed -> Base64.getEncoder().encodeToString(ByteArray(32) { (it + seed).toByte() }) }
    private val dns = listOf("fd00:214::1", "10.214.0.1")
    private val endpoint = "[2001:db8::1]:51820"

    private fun sources(withDns: Boolean): Map<String, String> {
        val (privateKey, publicKey, psk) = keys
        val confDns = if (withDns) "DNS = fd00:214::1\nDNS = 10.214.0.1" else ""
        val xrayDns = if (withDns) """"remoteDNS":["fd00:214::1","10.214.0.1"],""" else ""
        val clashDns = if (withDns) """"remote-dns-resolve":true,"dns":["fd00:214::1","10.214.0.1"],""" else ""
        val conf = """
            [Interface]
            Address = 10.214.0.2/32
            Address = fd00:214::2/128
            PrivateKey = $privateKey
            MTU = 1420
            $confDns
            [Peer]
            PublicKey = $publicKey
            PresharedKey = $psk
            AllowedIPs = 0.0.0.0/0
            AllowedIPs = ::/0
            PersistentKeepalive = 25
            Endpoint = $endpoint
        """.trimIndent()
        val xray = """
            {"protocol":"wireguard","settings":{"secretKey":"$privateKey","address":["10.214.0.2/32","fd00:214::2/128"],
            "mtu":1420,"noKernelTun":true,$xrayDns"peers":[{"publicKey":"$publicKey","preSharedKey":"$psk",
            "endpoint":"$endpoint","allowedIPs":["0.0.0.0/0","::/0"],"keepAlive":25}]}}
        """.trimIndent()
        val clash = """
            {"type":"wireguard","name":"WG","ip":"10.214.0.2","ipv6":"fd00:214::2","private-key":"$privateKey",
            "udp":true,"mtu":1420,$clashDns"peers":[{"public-key":"$publicKey","pre-shared-key":"$psk","server":"2001:db8::1",
            "port":51820,"allowed-ips":["0.0.0.0/0","::/0"],"persistent-keepalive":25}]}
        """.trimIndent()
        val sing = """
            {"endpoints":[{"type":"wireguard","address":["10.214.0.2/32","fd00:214::2/128"],"private_key":"$privateKey",
            "mtu":1420,"peers":[{"address":"2001:db8::1","port":51820,"public_key":"$publicKey","pre_shared_key":"$psk",
            "allowed_ips":["0.0.0.0/0","::/0"],"persistent_keepalive_interval":25}]}]}
        """.trimIndent()
        return buildMap {
            put("CONF", conf)
            put("Xray", """{"outbounds":[$xray]}""")
            put("Clash", """{"proxies":[$clash]}""")
            put("YAML", "proxies:\n  - " + clash.replace("\n", " "))
            if (!withDns) put("sing-box", sing)
        }
    }

    @Test
    fun duplicateRemovalKeepsChangesToPskAndResolverPriority() = runBlocking {
        val formats = sources(true)
        val xray = formats.getValue("Xray")
        val clash = formats.getValue("Clash")
        val rotated = xray.replace(keys[2], Base64.getEncoder().encodeToString(ByteArray(32) { 7 }))
        val reordered = clash.replace(""""fd00:214::1","10.214.0.1"""", """"10.214.0.1","fd00:214::1"""")
        val text = "[$xray,$clash,$rotated,$reordered]"
        val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(text, filter))
        assertEquals(4, preview.usable)
        assertEquals(1, preview.counts.duplicates)
        assertEquals(3, preview.counts.eligible)
        val sub = Subscription(SubscriptionId("in"), "test", SubscriptionSource.Inline(Secret(text)))
        val profiles = assertIs<UpdateResult.Ready>(updater.update(sub, filter)).candidate.profiles
        assertEquals(3, profiles.map { it.id }.distinct().size)
        val protocols = profiles.map { assertIs<ProtocolSpec.WireGuard>(it.protocol) }
        assertEquals(setOf(dns, dns.reversed()), protocols.map { it.remoteDns }.toSet())
        assertEquals(2, protocols.map { it.presharedKey }.distinct().size)
        assertTrue(keys.none { it in preview.toString() })
    }

    @Test
    fun dualStackProfilesKeepFieldsThroughStorageAndXray() = runBlocking {
        val ids = mutableMapOf<Boolean, ProfileId>()
        for (withDns in listOf(false, true)) {
            val expected = ProtocolSpec.WireGuard(
                Secret(keys[0]), Secret(keys[1]), Secret(keys[2]), listOf("10.214.0.2/32", "fd00:214::2/128"),
                listOf("0.0.0.0/0", "::/0"), 1420, 25, if (withDns) dns else emptyList(),
            )
            for ((format, source) in sources(withDns)) {
                for (text in listOf(source, Base64.getEncoder().encodeToString(source.toByteArray()))) {
                    val label = "$format dns=$withDns"
                    val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(text, filter), label)
                    assertEquals(1, preview.counts.eligible, label)
                    val sub = Subscription(SubscriptionId("in"), "test", SubscriptionSource.Inline(Secret(text)))
                    val profile = assertIs<UpdateResult.Ready>(updater.update(sub, filter), label).candidate.profiles.single()
                    assertEquals(expected, profile.protocol, label)
                    assertEquals(endpoint, profile.endpoint.toString(), label)
                    assertEquals(ids.getOrPut(withDns) { profile.id }, profile.id, label)
                    val ir = base.copy(profiles = listOf(profile))
                    val redacted = ConfigWriter.write(ir)
                    assertTrue(keys.none { it in redacted || it in profile.toString() || it in preview.toString() }, label)
                    val restored = ConfigLoader().load(ConfigWriter.write(ir, ConfigWriter.Mode.FULL)).valueOrNull()!!.ir
                    assertEquals(profile, restored.profiles.single(), label)
                    val compiled = XrayCompiler().compile(restored, CompilePlan(profile.id, withTun = true)).valueOrNull()!!
                    val json = Json.parse(compiled.payloadForEngine()) as JsonObject
                    val proxy = (json["outbounds"] as JsonArray).items.filterIsInstance<JsonObject>()
                        .single { it["tag"] == JsonString(XrayBackend.TAG_PROXY) }
                    assertEquals(JsonBool(true), (proxy["settings"] as JsonObject)["noKernelTun"], label)
                    val imported = PayloadDecoder.decode(Json.write(proxy).toByteArray(), "in", 1).valueOrNull()!!.profiles.single()
                    assertEquals(profile.id, imported.id, label)
                    assertEquals(expected, imported.protocol, label)
                }
            }
        }
        assertNotEquals(ids[true], ids[false])
    }
}

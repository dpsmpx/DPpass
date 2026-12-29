package com.dpsmpx.dppass.tests.integration

import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ConfigWriter
import com.dpsmpx.dppass.config.Hysteria2Backend
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.config.TlsFingerprint
import com.dpsmpx.dppass.connection.EngineProfileFilter
import com.dpsmpx.dppass.connection.ImportClassifier
import com.dpsmpx.dppass.connection.ImportKind
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.xray.XrayBackend
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.subscriptions.InlineSubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.PayloadDecoder
import com.dpsmpx.dppass.subscriptions.ShareLinkParser
import com.dpsmpx.dppass.subscriptions.Subscription
import com.dpsmpx.dppass.subscriptions.SubscriptionSource
import com.dpsmpx.dppass.subscriptions.SubscriptionUpdater
import com.dpsmpx.dppass.subscriptions.UpdateResult
import com.dpsmpx.dppass.subscriptions.previewCounts
import kotlinx.coroutines.runBlocking
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class HysteriaImportContractTest {
    private val base = ConfigLoader().load(
        File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText(),
    ).valueOrNull()!!.ir
    private val filter = EngineProfileFilter(XrayBackend.CAPABILITIES)
    private val clock = ManualClock(1000)
    private val updater = SubscriptionUpdater(InlineSubscriptionFetcher(clock), clock, "test")
    private val password = "тест:synthetic+@/#%-1"
    private val auth = "тест:synthetic+%40%2F%23%25-1"
    private val sni = "hysteria.example.test"
    private val v6 = "2001:db8::1"
    private val uri = "hysteria2://$auth@[$v6]:443/?sni=$sni"
    private val masked = "$uri&obfs=salamander&obfs-password=аб"
    private val upstream = "$uri&dppass_backend=upstream"

    private fun encoded(text: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())

    private suspend fun update(text: String): List<ServerProfile> {
        val sub = Subscription(SubscriptionId("in"), "test", SubscriptionSource.Inline(Secret(text)))
        return assertIs<UpdateResult.Ready>(updater.update(sub, filter)).candidate.profiles
    }

    private fun proxy(profile: ServerProfile): JsonObject {
        val ir = base.copy(profiles = listOf(profile))
        val safe = ConfigWriter.write(ir)
        assertFalse("synthetic" in safe || "аб" in safe)
        val restored = ConfigLoader().load(ConfigWriter.write(ir, ConfigWriter.Mode.FULL)).valueOrNull()!!.ir
        val compiled = XrayCompiler().compile(restored, CompilePlan(profile.id, withTun = true)).valueOrNull()!!
        val config = Json.parse(compiled.payloadForEngine()) as JsonObject
        return (config["outbounds"] as JsonArray).items.filterIsInstance<JsonObject>()
            .single { it["tag"] == JsonString(XrayBackend.TAG_PROXY) }
    }

    @Test
    fun uriAndExternalFormatsPreserveAuthTlsAndSalamander() = runBlocking {
        val xray = """
            {"outbounds":[{"protocol":"hysteria","settings":{"version":2,"address":"$v6","port":443},
            "streamSettings":{"network":"hysteria","security":"tls","hysteriaSettings":{"version":2,"auth":"$password"},
            "tlsSettings":{"serverName":"$sni","allowInsecure":false,"alpn":["h3"]},
            "finalmask":{"udp":[{"type":"salamander","settings":{"password":"аб"}}]}}}]}
        """.trimIndent()
        val sing = """
            {"outbounds":[{"type":"hysteria2","server":"$v6","server_port":443,"password":"$password",
            "tls":{"enabled":true,"server_name":"$sni","insecure":false,"alpn":["h3"]},
            "obfs":{"type":"salamander","password":"аб"}}]}
        """.trimIndent()
        val clash = """
            proxies:
              - name: test
                type: hysteria2
                server: "$v6"
                port: 443
                password: "$password"
                sni: $sni
                skip-cert-verify: false
                alpn: [h3]
                udp: true
                obfs: salamander
                obfs-password: аб
        """.trimIndent()
        for (raw in listOf("$masked&alpn=h3&security=tls", xray, sing, clash)) {
            val plain = update(raw).single()
            for (text in listOf(raw, encoded(raw))) {
                val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(text, filter))
                assertEquals(1, preview.counts.eligible)
                assertFalse("synthetic" in preview.toString())
                val profile = update(text).single()
                assertEquals(plain.id, profile.id)
                assertEquals(Hysteria2Backend.XRAY, assertIs<ProtocolSpec.Hysteria2>(profile.protocol).backend)
                val outbound = proxy(profile)
                assertEquals(JsonString("hysteria"), outbound["protocol"])
                assertEquals(JsonString(v6), (outbound["settings"] as JsonObject)["address"])
                val stream = outbound["streamSettings"] as JsonObject
                assertEquals(JsonString("tls"), stream["security"])
                assertEquals(JsonString(sni), (stream["tlsSettings"] as JsonObject)["serverName"])
                assertTrue((stream["hysteriaSettings"] as JsonObject)["auth"] == JsonString(password))
                val mask = ((stream["finalmask"] as JsonObject)["udp"] as JsonArray).items.single() as JsonObject
                assertEquals(JsonString("salamander"), mask["type"])
                assertTrue((mask["settings"] as JsonObject)["password"] == JsonString("аб"))
            }
        }
    }

    @Test
    fun upstreamRequiresExplicitSelectionAndSurvivesSaving() = runBlocking {
        for ((host, address) in listOf("[$v6]" to v6, "192.0.2.1" to "192.0.2.1")) {
            val raw = "hy2://$auth@$host:8443?sni=$sni&alpn=h3&dppass_backend=upstream"
            for (text in listOf(raw, encoded(raw))) {
                val profile = update(text).single()
                assertEquals(Hysteria2Backend.UPSTREAM, assertIs<ProtocolSpec.Hysteria2>(profile.protocol).backend)
                val outbound = proxy(profile)
                assertEquals(JsonString("dppass:upstream-hysteria2"), outbound["protocol"])
                assertNull(outbound["streamSettings"])
                val settings = outbound["settings"] as JsonObject
                assertEquals(JsonString(address), settings["address"])
                assertEquals(JsonString(sni), settings["server_name"])
                assertTrue(settings["auth"] == JsonString(password))
            }
        }
    }

    @Test
    fun defaultsPreserveIdentityAndConflictingOptionsAreRejected() {
        fun id(link: String) = ShareLinkParser.parse(link, "in").valueOrNull()!!.id
        val short = "hy2://$auth@192.0.2.1:443"
        assertEquals(id(short), id("$short?alpn=h3#test"))
        assertEquals(id(short), id("$short?security=tls&alpn=h3"))
        val tail = "sni=hysteria%2Eexample.test&dppass_backend=upstream"
        assertEquals(id("$short?$tail"), id("$short?%41lpn=h%33&$tail&security=tls#alias"))
        assertNotEquals(id(uri), id(upstream))
        assertNotEquals(id(uri), id(masked))
        for (bad in listOf("alpn=", "alpn=h2", "alpn=h3,h3", "alpn=h3&ALPN=h3", "alpn=H3", "security=none", "insecure=1", "fp=chrome")) {
            val result = ShareLinkParser.parse("$uri&$bad", "in")
            assertFalse(result.isSuccess)
            assertFalse("synthetic" in result.diagnostics.toString())
        }
    }

    @Test
    fun mixedSubscriptionKeepsBothClientsAndSkipsInvalidEntries() = runBlocking {
        val raw = listOf(
            "$uri#first", "$uri&alpn=h3#alias", "$upstream&security=tls", "$uri&alpn=h2",
            "$masked&dppass_backend=upstream", upstream.replace("[$v6]", "example.test"),
            uri.replace(auth, "synthetic%0D%0A"), masked.replace("аб", "abc"),
        ).joinToString("\n")
        for (text in listOf(raw, encoded(raw))) {
            val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(text, filter))
            assertEquals(1, preview.skipped)
            assertEquals(1, preview.counts.duplicates)
            assertEquals(4, preview.counts.invalid)
            assertEquals(2, preview.counts.eligible)
            assertFalse("synthetic" in preview.toString())
            val profiles = update(text)
            assertEquals("first", profiles.first().name)
            assertEquals(listOf("xray", "upstream"), profiles.map { (it.protocol as ProtocolSpec.Hysteria2).backend.wire })
        }
    }

    @Test
    fun unsupportedTlsIsReadableButExcludedByBothClients() {
        for (source in listOf(uri, upstream)) {
            val profile = ShareLinkParser.parse(source, "in").valueOrNull()!!
            val tls = profile.security as SecuritySpec.Tls
            proxy(profile.copy(security = tls.copy(alpn = listOf("h3"))))
            for (bad in listOf(tls.copy(alpn = listOf("h3", "h3")), tls.copy(alpn = listOf("h2")), tls.copy(fingerprint = TlsFingerprint.CHROME))) {
                val ir = base.copy(profiles = listOf(profile.copy(security = bad)))
                val json = ConfigWriter.write(ir, ConfigWriter.Mode.FULL)
                val decoded = PayloadDecoder.decode(json.toByteArray(), "in", 10).valueOrNull()!!
                val counts = decoded.previewCounts(filter)
                assertEquals(1, counts.unsupported)
                assertEquals(0, counts.eligible)
                val compiled = XrayCompiler().compile(ir, CompilePlan(profile.id, withTun = true))
                assertFalse(compiled.isSuccess)
            }
        }
    }

    @Test
    fun documentAndCompilerRejectInvalidHttp3HeaderValues() {
        for (source in listOf(uri, upstream)) {
            val profile = ShareLinkParser.parse(source, "in").valueOrNull()!!
            val proto = profile.protocol as ProtocolSpec.Hysteria2
            val plan = CompilePlan(profile.id, withTun = true)
            for (c in listOf('\u0000', '\r', '\n', '\u001f', '\u007f')) {
                val bad = profile.copy(protocol = proto.copy(password = Secret("synthetic${c}test")))
                val ir = base.copy(profiles = listOf(bad))
                val loaded = ConfigLoader().load(ConfigWriter.write(ir, ConfigWriter.Mode.FULL))
                val compiled = XrayCompiler().compile(ir, plan)
                assertFalse(loaded.isSuccess || compiled.isSuccess)
                assertFalse("synthetic" in (loaded.diagnostics + compiled.diagnostics).toString())
            }
        }
    }
}

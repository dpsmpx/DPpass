package com.dpsmpx.dppass.tests.integration

import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.connection.EngineProfileFilter
import com.dpsmpx.dppass.connection.ImportClassifier
import com.dpsmpx.dppass.connection.ImportKind
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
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
import kotlin.test.assertFalse
import kotlin.test.assertIs

class TransportContractTest {
    private val base = ConfigLoader().load(
        File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText(),
    ).valueOrNull()!!.ir
    private val filter = EngineProfileFilter(XrayBackend.CAPABILITIES)
    private val clock = ManualClock(1000)
    private val updater = SubscriptionUpdater(InlineSubscriptionFetcher(clock), clock, "test")

    @Test
    fun panelDefaultsRoundTripThroughPreviewUpdateAndCompilation() = runBlocking {
        val secret = "00000000-0000-4000-8000-000000000022"
        val endpoint = """"address":"192.0.2.1","port":443"""
        val credentials = mapOf(
            "vless" to """"id":"$secret","encryption":"none"""",
            "vmess" to """"id":"$secret","security":"auto","alterId":0""",
            "trojan" to """"password":"$secret"""",
        )
        val path = """"path":"/payload","host":"payload.example.test""""
        val transports = mapOf(
            "ws" to path,
            "httpupgrade" to path,
            "grpc" to """"serviceName":"payload"""",
            "xhttp" to """$path,"mode":"stream-one"""",
        )
        val mux = """"mux":{"enabled":false,"concurrency":-1,"xudpConcurrency":8,"xudpProxyUDP443":"reject"},"""
        val defaults = """
            "multiMode":false,"authority":"","idle_timeout":0,"health_check_timeout":0,
            "permit_without_stream":false,"initial_windows_size":0,"user_agent":"",
        """.trimIndent()
        for ((protocol, account) in credentials) {
            for ((network, settings) in transports) {
                val label = "$protocol/$network"
                fun entry(options: String, extra: String = "") = """
                    {"protocol":"$protocol",$extra"settings":{$endpoint,$account},
                    "streamSettings":{"network":"$network","security":"tls","tlsSettings":{"serverName":"payload.example.test"},
                    "${network}Settings":{$options}}}
                """.trimIndent()
                val explicit = when (network) {
                    "ws" -> """"path":"/payload","headers":{"hOsT":"payload.example.test"}"""
                    "grpc" -> defaults + settings
                    else -> settings
                }
                val panel = entry(explicit, mux)
                val pair = """{"outbounds":[${entry(settings)},$panel]}"""
                val decoded = PayloadDecoder.decode(pair.toByteArray(), "s", 4).valueOrNull()!!
                assertEquals(2, decoded.profiles.size, label)
                assertEquals(decoded.profiles.first().id, decoded.profiles.last().id, label)
                val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(pair, filter))
                assertEquals(2, preview.usable, label)
                assertEquals(1, preview.counts.duplicates, label)
                assertEquals(1, preview.counts.eligible, label)
                assertFalse(secret in preview.toString())
                val text = """{"outbounds":[$panel]}"""
                var firstId: ProfileId? = null
                for (body in listOf(text, Base64.getEncoder().encodeToString(text.toByteArray()))) {
                    val sub = Subscription(SubscriptionId("in"), "test", SubscriptionSource.Inline(Secret(body)))
                    val profiles = assertIs<UpdateResult.Ready>(updater.update(sub, filter), label).candidate.profiles
                    val profile = profiles.single()
                    if (firstId == null) firstId = profile.id
                    assertEquals(firstId, profile.id, label)
                    val plan = CompilePlan(profile.id, withTun = true)
                    val compiled = XrayCompiler().compile(base.copy(profiles = profiles), plan).valueOrNull()!!
                    val config = Json.parse(compiled.payloadForEngine()) as JsonObject
                    val proxy = (config["outbounds"] as JsonArray).items.filterIsInstance<JsonObject>()
                        .single { it["tag"] == JsonString(XrayBackend.TAG_PROXY) }
                    assertEquals(JsonString(protocol), proxy["protocol"], label)
                    assertEquals(null, proxy["mux"], label)
                    val stream = proxy["streamSettings"] as JsonObject
                    assertEquals(JsonString(network), stream["network"], label)
                    assertEquals(JsonString("tls"), stream["security"], label)
                    assertEquals(JsonString("payload.example.test"), (stream["tlsSettings"] as JsonObject)["serverName"], label)
                    assertEquals(Json.parse("{$settings}"), stream["${network}Settings"], label)
                }
            }
        }
    }
}

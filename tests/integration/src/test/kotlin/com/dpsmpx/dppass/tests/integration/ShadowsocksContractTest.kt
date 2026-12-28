package com.dpsmpx.dppass.tests.integration

import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ShadowsocksMethod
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
import kotlin.test.assertTrue

class ShadowsocksContractTest {
    private val base = ConfigLoader().load(
        File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText(),
    ).valueOrNull()!!.ir
    private val filter = EngineProfileFilter(XrayBackend.CAPABILITIES)
    private val clock = ManualClock(1000)
    private val updater = SubscriptionUpdater(InlineSubscriptionFetcher(clock), clock, "test")

    private fun encoded(text: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(text.toByteArray())

    @Test
    fun mixedSubscriptionExcludesInvalidKeysAndUnsupportedPlugins() = runBlocking {
        val key = Base64.getEncoder().encodeToString(ByteArray(32) { 7 })
        fun link(method: String, password: String) = "ss://${encoded("$method:$password")}@192.0.2.5:8388"
        val valid = link("2022-blake3-aes-256-gcm", key)
        val text = listOf(
            "$valid#first",
            "$valid#alias",
            link("2022-blake3-aes-128-gcm", key),
            link("2022-blake3-chacha20-poly1305", "$key:$key"),
            link("2022-blake3-aes-256-gcm", "invalid"),
            "$valid/?plugin=unsupported",
        ).joinToString("\n")
        val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(text, filter))
        assertEquals(1, preview.skipped)
        assertEquals(1, preview.counts.duplicates)
        assertEquals(3, preview.counts.invalid)
        assertEquals(1, preview.counts.eligible)
        assertFalse(key in preview.toString())
        val sub = Subscription(SubscriptionId("in"), "test", SubscriptionSource.Inline(Secret(text)))
        val candidate = assertIs<UpdateResult.Ready>(updater.update(sub, filter)).candidate
        assertEquals("first", candidate.profiles.single().name)
    }

    @Test
    fun credentialsSurvivePreviewSubscriptionAndCompilation() = runBlocking {
        for (method in ShadowsocksMethod.entries) {
            val expected = method.keyBytes?.let { size ->
                Base64.getEncoder().encodeToString(ByteArray(size) { if (it % 2 == 0) -1 else -5 })
            } ?: "test:пароль🔑@+/%?#"
            val password = expected.trimEnd('=')
            val credentials = "${method.wire}:$password"
            val link = "ss://${encoded(credentials)}@[2001:db8::5]:8388#test"
            val legacy = "ss://${encoded("$credentials@[2001:db8::5]:8388")}#test"
            val sip = """
                {"version":1,"servers":[{"id":"00000000-0000-4000-8000-000000000001","remarks":"test",
                "server":"2001:db8::5","server_port":8388,"method":"${method.wire}","password":"$password"}]}
            """.trimIndent()
            val settings = """"address":"2001:db8::5","port":8388,"method":"${method.wire}","password":"$password""""
            val xray = """{"protocol":"shadowsocks","tag":"test","settings":{$settings}}"""
            val servers = """{"protocol":"shadowsocks","tag":"test","settings":{"servers":[{$settings}]}}"""
            val sing = """
                {"type":"shadowsocks","tag":"test","server":"2001:db8::5","server_port":8388,
                "method":"${method.wire}","password":"$password"}
            """.trimIndent()
            val clash = """
                {"type":"ss","name":"test","server":"2001:db8::5","port":8388,
                "cipher":"${method.wire}","password":"$password","udp":true}
            """.trimIndent()
            val yaml = "proxies:\n  - " + clash.replace("\n", " ")
            val sources = mapOf(
                "SIP002" to link, "legacy" to legacy, "SIP008" to sip,
                "Xray" to """{"outbounds":[$xray]}""", "Xray servers" to """{"outbounds":[$servers]}""",
                "sing-box" to """{"outbounds":[$sing]}""", "Clash" to """{"proxies":[$clash]}""", "YAML" to yaml,
            )
            val ids = mutableMapOf<String, ProfileId>()
            for ((format, raw) in sources) {
                for (text in listOf(raw, encoded(raw))) {
                    val label = "${method.wire} / $format"
                    val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(text, filter), label)
                    assertEquals(1, preview.counts.eligible, label)
                    assertFalse(password in preview.toString())
                    val sub = Subscription(SubscriptionId("in"), "test", SubscriptionSource.Inline(Secret(text)))
                    val profile = assertIs<UpdateResult.Ready>(updater.update(sub, filter), label).candidate.profiles.single()
                    assertEquals(ids.getOrPut(format) { profile.id }, profile.id, label)
                    assertEquals("test", profile.name, label)
                    val compiled = XrayCompiler().compile(base.copy(profiles = listOf(profile)), CompilePlan(profile.id, withTun = true))
                    val config = Json.parse(compiled.valueOrNull()!!.payloadForEngine()) as JsonObject
                    val proxy = (config["outbounds"] as JsonArray).items.filterIsInstance<JsonObject>()
                        .single { it["tag"] == JsonString(XrayBackend.TAG_PROXY) }
                    assertEquals(JsonString("shadowsocks"), proxy["protocol"], label)
                    val output = proxy["settings"] as JsonObject
                    assertEquals(JsonString(method.wire), output["method"], label)
                    assertTrue((output["password"] as JsonString).value == expected, label)
                }
            }
            // Legacy использует другой текст ссылки для того же подключения.
            assertEquals(1, ids.filterKeys { it != "legacy" }.values.distinct().size, method.wire)
            val mixed = """[$xray,$servers,$sing,$clash,$sip,"$link"]"""
            for (text in listOf(mixed, encoded(mixed))) {
                val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(text, filter))
                assertEquals(6, preview.usable, method.wire)
                assertEquals(5, preview.counts.duplicates, method.wire)
                assertEquals(1, preview.counts.eligible, method.wire)
                val sub = Subscription(SubscriptionId("in"), "test", SubscriptionSource.Inline(Secret(text)))
                val profile = assertIs<UpdateResult.Ready>(updater.update(sub, filter)).candidate.profiles.single()
                assertEquals(ids.getValue("SIP002"), profile.id)
            }
        }
    }
}

package com.dpsmpx.dppass.tests.integration

import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.xray.XrayBackend
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.subscriptions.PayloadDecoder
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals

class HttpsConnectContractTest {
    @Test
    fun explicitAlpnSurvivesImportAndXrayCompilation() {
        val base = ConfigLoader().load(
            File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText(),
        ).valueOrNull()!!.ir
        val uri = "https-proxy://test:test-password@192.0.2.1:443?sni=connect.example.test&alpn=http%2F1.1%2Ch2"
        val xray = """
            {"outbounds":[{"protocol":"http","settings":{"address":"192.0.2.1","port":443,"user":"test","pass":"test-password"},
            "streamSettings":{"security":"tls","tlsSettings":{"serverName":"connect.example.test","alpn":["http/1.1","h2"]}}}]}
        """.trimIndent()
        val sing = """
            {"outbounds":[{"type":"http","server":"192.0.2.1","server_port":443,"username":"test","password":"test-password",
            "tls":{"enabled":true,"server_name":"connect.example.test","alpn":["http/1.1","h2"]}}]}
        """.trimIndent()
        val clash = """
            proxies:
              - name: Test
                type: http
                server: 192.0.2.1
                port: 443
                username: test
                password: test-password
                tls: true
                sni: connect.example.test
                alpn: [http/1.1, h2]
        """.trimIndent()
        for ((format, text) in mapOf("uri" to uri, "xray" to xray, "sing" to sing, "clash" to clash)) {
            val profiles = PayloadDecoder.decode(text.toByteArray(), "s", 10).valueOrNull()!!.profiles
            assertEquals(1, profiles.size, format)
            val plan = CompilePlan(profiles.single().id, withTun = true)
            val compiled = XrayCompiler().compile(base.copy(profiles = profiles), plan).valueOrNull()!!
            val config = Json.parse(compiled.payloadForEngine()) as JsonObject
            val proxy = (config["outbounds"] as JsonArray).items.filterIsInstance<JsonObject>()
                .single { it["tag"] == JsonString(XrayBackend.TAG_PROXY) }
            val stream = proxy["streamSettings"] as JsonObject
            assertEquals(JsonString("tls"), stream["security"])
            val tls = stream["tlsSettings"] as JsonObject
            assertEquals(JsonString("connect.example.test"), tls["serverName"])
            assertEquals(listOf(JsonString("http/1.1"), JsonString("h2")), (tls["alpn"] as JsonArray).items, format)
        }
    }
}

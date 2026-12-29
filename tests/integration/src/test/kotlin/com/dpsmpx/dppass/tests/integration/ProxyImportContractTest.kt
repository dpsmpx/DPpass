package com.dpsmpx.dppass.tests.integration

import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ConfigWriter
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.xray.XrayBackend
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.subscriptions.PayloadDecoder
import com.dpsmpx.dppass.subscriptions.ShareLinkParser
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ProxyImportContractTest {
    private val base = ConfigLoader().load(
        File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText(),
    ).valueOrNull()!!.ir

    private fun profiles(text: String) = PayloadDecoder.decode(text.toByteArray(), "s", 10).valueOrNull()?.profiles.orEmpty()

    private val sing = """{"type":"socks","server":"2001:db8::1","server_port":1080,"version":"5"}"""

    @Test
    fun disabledUdpOverTcpPreservesIdentityWithoutWideningOtherPolicies() {
        val expected = profiles(sing).single().id
        fun variant(key: String, value: String) = sing.dropLast(1) + ""","$key":$value}"""
        val disabled = variant("udp_over_tcp", "false")
        assertEquals(expected, profiles(disabled).single().id)
        for (invalid in listOf("true", "\"false\"", "0", "null", "{}", """{"enabled":true}""")) {
            assertTrue(profiles(variant("udp_over_tcp", invalid)).isEmpty())
        }
        for (network in listOf("tcp", "udp")) {
            assertTrue(profiles(variant("network", "\"$network\"")).isEmpty())
        }
        val mixed = """{"outbounds":[${variant("udp_over_tcp", "true")},$disabled]}"""
        assertEquals(listOf(expected), profiles(mixed).map { it.id })
    }

    @Test
    fun noSecondAuthorityOrPathInsideProxyCredentials() {
        for (scheme in listOf("socks5", "http-proxy", "https-proxy")) {
            for (bad in listOf("u:p@one.test:80@two.test:443", "one.test:80/path@two.test:443", "u:p\\q@one.test:80", "u:p@one.test:+80")) {
                assertFalse(ShareLinkParser.parse("$scheme://$bad", "s").isSuccess)
            }
        }
        assertFalse(ShareLinkParser.parse("https-proxy://u:p@one.test:443?sni=invalid%20host", "s").isSuccess)
        assertFalse(ShareLinkParser.parse("socks5://u:p\uD800%2B@one.test:1080", "s").isSuccess)
    }

    @Test
    fun onlyHttp11AndHttp2ReachHttpsConnect() {
        val profile = profiles("https-proxy://u:p@one.test:443").single()
        val tls = profile.security as SecuritySpec.Tls
        for (alpn in listOf(listOf("h3"), listOf("http/1.1", "h3"), listOf("h2", "h2"))) {
            val ir = base.copy(profiles = listOf(profile.copy(security = tls.copy(alpn = alpn))))
            val loaded = ConfigLoader().load(ConfigWriter.write(ir, ConfigWriter.Mode.FULL))
            val compiled = XrayCompiler().compile(ir, CompilePlan(profile.id, withTun = true))
            assertFalse(loaded.isSuccess)
            assertFalse(compiled.isSuccess)
        }
    }

    @Test
    fun incompleteOrInvalidCredentialsNeverBecomeAnonymous() {
        for (scheme in listOf("socks5", "http-proxy", "https-proxy")) {
            val host = "one.test:1080"
            for (bad in listOf("u:", ":p", "u", "u:%FF", "u:%ED%A0%80")) {
                assertTrue(profiles("$scheme://$bad@$host").isEmpty())
            }
            val profile = profiles("$scheme://u:synthetic-secret@$host").single()
            val json = ConfigWriter.write(base.copy(profiles = listOf(profile)), ConfigWriter.Mode.FULL)
            val invalid = ConfigLoader().load(json.replace("synthetic-secret", """synthetic-secret\uD800"""))
            assertFalse(invalid.isSuccess)
            assertFalse(invalid.diagnostics.toString().contains("synthetic-secret"))
            val colon = profiles("$scheme://a%3Ab:c@$host")
            assertEquals(scheme == "socks5", colon.isNotEmpty())
            assertEquals(scheme != "https-proxy", profiles("$scheme://$host").isNotEmpty())
        }
        val tooLong = "ю".repeat(128)
        assertTrue(profiles("socks5://$tooLong:p@one.test:1080").isEmpty())
        assertTrue(profiles("socks5://u:$tooLong@one.test:1080").isEmpty())
    }

    @Test
    fun credentialsSurviveImportSaveAndCompilation() {
        val user = "ю".repeat(127) + "+"
        val password = "я".repeat(125) + "@/#:+"
        for ((scheme, protocol) in mapOf("socks5" to "socks", "http-proxy" to "http", "https-proxy" to "http")) {
            val secure = scheme == "https-proxy"
            val uri = "$scheme://$user:${"я".repeat(125)}%40%2F%23:+@[2001:db8::1]:1080#test"
            val xTls = if (secure) ""","streamSettings":{"security":"tls"}""" else ""
            val sTls = if (secure) ""","tls":{"enabled":true}""" else ""
            val clashType = if (protocol == "socks") "socks5" else "http"
            val xray = """
                {"outbounds":[{"protocol":"$protocol","settings":{"servers":[{"address":"2001:db8::1","port":1080,
                "users":[{"user":"$user","pass":"$password"}]}]}$xTls}]}
            """.trimIndent()
            val singBox = """
                {"outbounds":[{"type":"$protocol","server":"2001:db8::1","server_port":1080,
                "username":"$user","password":"$password"$sTls}]}
            """.trimIndent()
            val clash = """
                proxies:
                  - name: Test
                    type: $clashType
                    server: "2001:db8::1"
                    port: 1080
                    username: "$user"
                    password: "$password"
                    tls: $secure
            """.trimIndent()
            val encoded = Base64.getEncoder().encodeToString(uri.toByteArray())
            for ((format, source) in mapOf("uri" to uri, "base64" to encoded, "xray" to xray, "sing" to singBox, "clash" to clash)) {
                val imported = profiles(source)
                assertEquals(1, imported.size, "$scheme $format")
                val ir = base.copy(profiles = imported)
                val safe = ConfigWriter.write(ir)
                assertFalse(user in safe || password in safe)
                val restored = ConfigLoader().load(ConfigWriter.write(ir, ConfigWriter.Mode.FULL)).valueOrNull()!!.ir
                val plan = CompilePlan(imported.single().id, withTun = true)
                val compiled = XrayCompiler().compile(restored, plan).valueOrNull()!!
                val config = Json.parse(compiled.payloadForEngine()) as JsonObject
                val proxy = (config["outbounds"] as JsonArray).items.filterIsInstance<JsonObject>()
                    .single { it["tag"] == JsonString(XrayBackend.TAG_PROXY) }
                assertEquals(JsonString(protocol), proxy["protocol"])
                val settings = proxy["settings"] as JsonObject
                assertEquals(JsonString("2001:db8::1"), settings["address"])
                assertTrue(settings["user"] == JsonString(user) && settings["pass"] == JsonString(password))
                assertEquals(secure, (proxy["streamSettings"] as JsonObject)["security"] == JsonString("tls"))
            }
        }
    }
}

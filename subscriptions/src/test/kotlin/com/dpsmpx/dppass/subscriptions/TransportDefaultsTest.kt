package com.dpsmpx.dppass.subscriptions

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class TransportDefaultsTest {
    private val secret = "private-test-value"
    private val uri = "trojan://$secret@192.0.2.1:443?security=tls&sni=example.com"
    private val grpc = "$uri&type=grpc&serviceName=payload"

    private fun xray(settings: String, mux: String = "") = """
        {"protocol":"trojan","settings":{"address":"192.0.2.1","port":443,"password":"$secret"},
        "streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"},$settings}$mux}
    """.trimIndent()

    private val service = """"network":"grpc","grpcSettings":{"serviceName":"payload"}"""

    @Test
    fun acceptsOrdinaryGrpcOnlyAndPreservesIdentity() {
        val standard = ShareLinkParser.parse(grpc, "s").valueOrNull()!!
        for (link in listOf("$grpc&mode=gun", grpc.replace("type=", "%6Dode=gun&type=") + "#name")) {
            assertEquals(standard.id, ShareLinkParser.parse(link, "s").valueOrNull()!!.id)
        }
        for (link in listOf("$grpc&mode=multi", "$uri&type=ws&mode=gun", "$grpc&mode=gun&MODE=gun")) {
            assertEquals(null, ShareLinkParser.parse(link, "s").valueOrNull())
        }
        fun vmess(network: String, type: String): String {
            val json = """
                {"add":"192.0.2.1","port":443,"id":"00000000-0000-4000-8000-000000000022",
                "net":"$network","type":"$type","path":"payload","tls":"tls","sni":"example.com"}
            """.trimIndent()
            return "vmess://" + Base64.getEncoder().encodeToString(json.toByteArray())
        }
        val expected = ShareLinkParser.parse(vmess("grpc", "none"), "s").valueOrNull()!!
        assertEquals(expected.id, ShareLinkParser.parse(vmess("grpc", "gun"), "s").valueOrNull()!!.id)
        assertEquals(null, ShareLinkParser.parse(vmess("grpc", "multi"), "s").valueOrNull())
        assertEquals(null, ShareLinkParser.parse(vmess("grpc", "gun\n"), "s").valueOrNull())
        assertEquals(null, ShareLinkParser.parse(vmess("ws", "gun"), "s").valueOrNull())
    }

    @Test
    fun rejectsAmbiguityActiveOptionsAndInvalidTypesWithoutDisclosingSecrets() {
        val rejected = buildList {
            for (mux in listOf(
                "null", "false", "{}", """{"enabled":true}""", """{"enabled":"false"}""",
                """{"enabled":false,"concurrency":-32769}""", """{"enabled":false,"xudpConcurrency":32768}""",
                """{"enabled":false,"concurrency":1.5}""", """{"enabled":false,"xudpProxyUDP443":"unknown"}""",
                """{"enabled":false,"protocol":"$secret"}""",
            )) {
                add(xray(service, ""","mux":$mux"""))
            }
            for (option in listOf(
                """"multiMode":true""", """"multiMode":0""", """"authority":"$secret"""", """"idle_timeout":1""",
                """"health_check_timeout":"0"""", """"initial_windows_size":-1""", """"permit_without_stream":true""",
                """"user_agent":"$secret"""", """"future":false""", """"authority":null""",
            )) {
                add(xray(service.dropLast(1) + ",$option}"))
            }
            for (headers in listOf(
                """"host":"a.test","headers":{"Host":"a.test"}""",
                """"headers":{"Host":"a.test","host":"b.test"}""",
                """"headers":{"hOst":null}""", """"headers":{"Authorization":"$secret"}""",
            )) {
                add(xray(""""network":"ws","wsSettings":{"path":"/payload",$headers}"""))
            }
        }
        val entries = (rejected + xray(service)).joinToString(",")
        val result = PayloadDecoder.decode("""{"outbounds":[$entries]}""".toByteArray(), "s", 80)
        assertEquals(listOf("outbounds[${rejected.size}]"), result.valueOrNull()!!.paths)
        assertEquals(rejected.indices.map { "outbounds[$it]" }, result.diagnostics.mapNotNull { it.path })
        assertFalse(secret in result.diagnostics.toString())
    }

    @Test
    fun acceptsOnlyExplicitlyDisabledSingBoxAndMihomoMultiplexing() {
        val sing = """
            {"type":"trojan","server":"192.0.2.1","server_port":443,"password":"$secret",
            "tls":{"enabled":true,"server_name":"example.com"},"transport":{"type":"grpc","service_name":"payload"}}
        """.trimIndent()
        val clash = """
            proxies:
              - name: test
                type: trojan
                server: 192.0.2.1
                port: 443
                password: $secret
                sni: example.com
                udp: true
                network: grpc
                grpc-opts:
                  grpc-service-name: payload
        """.trimIndent()
        fun singPayload(extra: String) = """{"outbounds":[${sing.dropLast(1)}$extra}]}"""
        fun decode(text: String) = PayloadDecoder.decode(text.toByteArray(), "s", 4).valueOrNull()?.profiles.orEmpty()
        val singDefault = decode(singPayload("")).single()
        val clashDefault = decode(clash).single()
        assertEquals(singDefault.id, decode(singPayload(""","multiplex":{"enabled":false}""")).single().id)
        val disabled = "$clash\n    smux:\n      enabled: false"
        assertEquals(clashDefault.id, decode(disabled).single().id)
        for (options in listOf("""{"enabled":true}""", """{"enabled":false,"padding":true}""", "null")) {
            assertTrue(decode(singPayload(""","multiplex":$options""")).isEmpty())
        }
        assertTrue(decode("$clash\n    smux:\n      enabled: true").isEmpty())
        assertTrue(decode("$disabled\n      protocol: h2mux").isEmpty())
        assertTrue(decode(disabled.replace("udp: true", "udp: false")).isEmpty())
    }
}

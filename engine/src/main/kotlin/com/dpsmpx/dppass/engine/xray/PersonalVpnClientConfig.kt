package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigValidator
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.core.RuleId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsStrategy
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.routing.RouteAction
import com.dpsmpx.dppass.routing.RoutingPolicy
import com.dpsmpx.dppass.routing.Rule
import java.util.Base64

/** D-162: public assignment, not a credential or proof of reachability.
 * Only the client combines it with its own local private key. */
object PersonalVpnClientConfig {
    data class Assignment(
        val serverPublicKey: String,
        val clientPublicKey: String,
        val slot: Int,
        val endpoint: String,
        val port: Int,
        val dnsIpv4: String,
    ) {
        val serverId: String get() = Checksums.sha256(Base64.getDecoder().decode(serverPublicKey))
        val address: String get() = "10.214.128.$slot/32"
    }

    class Document internal constructor(val payload: Secret)

    private const val FORMAT = "dppass.personal-vpn-client"
    private const val MAX_BYTES = 2048

    private fun valid(a: Assignment): Boolean =
        WireGuardKeys.canonical(a.serverPublicKey) == a.serverPublicKey &&
            WireGuardKeys.canonical(a.clientPublicKey) == a.clientPublicKey &&
            a.serverPublicKey != a.clientPublicKey && a.slot in 2..17 &&
            (PersonalVpnProtectedEgressCompiler.isPublicIpv4(a.endpoint) || PersonalVpnProtectedEgressCompiler.isLanIpv4(a.endpoint)) &&
            PersonalVpnProtectedEgressCompiler.isPublicIpv4(a.dnsIpv4) &&
            a.port in 1024..65535

    fun encode(a: Assignment): Outcome<String> {
        if (!valid(a)) return refused()
        return Outcome.Success(
            Json.write(
                Json.obj(
                    "format" to Json.str(FORMAT),
                    "version" to Json.num(1),
                    "server_public_key" to Json.str(a.serverPublicKey),
                    "client_public_key" to Json.str(a.clientPublicKey),
                    "slot" to Json.num(a.slot),
                    "endpoint" to Json.str(a.endpoint),
                    "port" to Json.num(a.port),
                    "dns_ipv4" to Json.str(a.dnsIpv4),
                ),
                pretty = false,
            ),
        )
    }

    fun decode(raw: String): Outcome<Assignment> {
        if (raw.length > MAX_BYTES || raw.encodeToByteArray().size > MAX_BYTES) return refused()
        return try {
            val root = Json.parse(raw) as JsonObject
            require(root.fields.keys == setOf("format", "version", "server_public_key", "client_public_key", "slot", "endpoint", "port", "dns_ipv4"))
            require(root["format"] == JsonString(FORMAT) && root["version"] == JsonNumber("1"))
            fun str(key: String) = (root[key] as JsonString).value
            fun num(key: String) = checkNotNull((root[key] as JsonNumber).toIntOrNull())
            val a = Assignment(str("server_public_key"), str("client_public_key"), num("slot"), str("endpoint"), num("port"), str("dns_ipv4"))
            if (valid(a)) Outcome.Success(a) else refused()
        } catch (_: Exception) {
            refused()
        }
    }

    /** The caller must obtain the expected fingerprint independently from
     * the owner. Never trust a fingerprint merely embedded in a QR.
     * Full routes deliberately request both families; actual IPv6 transport
     * is blocked by the current server and OS kill-switch is separate. */
    fun compile(client: PersonalVpnIdentity, a: Assignment, expectedServerId: String): Outcome<Document> {
        if (!valid(a) || client.publicKey != a.clientPublicKey || a.serverId != expectedServerId) return refused()
        val text = buildString {
            appendLine("[Interface]")
            appendLine("PrivateKey = ${client.keyForCompiler()}")
            appendLine("Address = ${a.address}")
            appendLine("DNS = ${a.dnsIpv4}")
            appendLine("MTU = 1420")
            appendLine()
            appendLine("[Peer]")
            appendLine("PublicKey = ${a.serverPublicKey}")
            appendLine("Endpoint = ${a.endpoint}:${a.port}")
            appendLine("AllowedIPs = 0.0.0.0/0, ::/0")
            appendLine("PersistentKeepalive = 25")
        }
        return Outcome.Success(Document(Secret(text)))
    }

    /**
     * D-185: ephemeral single-peer Xray-compatible client IR. No ordinary
     * subscription, imported user policy, share, split routes or key export.
     * The server assigns IPv4 only; IPv6 destinations are explicitly blocked.
     */
    fun runtimeConfig(client: PersonalVpnIdentity, a: Assignment, expectedServerId: String): Outcome<ConfigIr> =
        runtime(client, a, expectedServerId, null)

    /** Local relay only, supplied by a trusted runtime owner. Never persist
     * the loopback endpoint as the verified assignment or export it to QR.
     * The caller must own the live relay and its native socket binding.
     */
    fun relayRuntimeConfig(
        client: PersonalVpnIdentity, a: Assignment, expectedServerId: String, localPort: Int,
    ): Outcome<ConfigIr> =
        if (localPort in 1024..65535) runtime(client, a, expectedServerId, localPort) else refused()

    private fun runtime(
        client: PersonalVpnIdentity, a: Assignment, expectedServerId: String, relayPort: Int?,
    ): Outcome<ConfigIr> {
        if (!valid(a) || client.publicKey != a.clientPublicKey || a.serverId != expectedServerId) return refused()
        val remote = Host.parse(if (relayPort == null) a.endpoint else "127.0.0.1") ?: return refused()
        val dnsHost = Host.parse(a.dnsIpv4) ?: return refused()
        val profile = ServerProfile(
            ProfileId("personal-vpn"), "Personal VPN", Endpoint(remote, relayPort ?: a.port),
            ProtocolSpec.WireGuard(
                privateKey = Secret(client.keyForCompiler()),
                publicKey = Secret(a.serverPublicKey),
                addresses = listOf(a.address),
                allowedIps = listOf("0.0.0.0/0"),
                mtu = 1420, keepalive = 25, remoteDns = listOf(a.dnsIpv4),
            ),
            TransportSpec.Native, SecuritySpec.None,
        )
        if (ConfigValidator.validateProfile(profile, "profile").any { it.isError }) return refused()
        return Outcome.Success(
            ConfigIr(
                "Personal VPN", listOf(profile),
                RoutingPolicy(
                    rules = listOf(Rule(RuleId("block-ipv6"), Conditions(ipCidrs = listOf(Cidr.ALL_V6)), RouteAction.BLOCK)),
                    defaultAction = RouteAction.PROXY, bypassLan = false, automaticDomestic = false,
                ),
                DnsPolicy(
                    servers = listOf(DnsServer("personal", DnsTransport.Udp(Endpoint(dnsHost, 53)), DnsRoute.TUNNEL)),
                    defaultServerId = "personal", strategy = DnsStrategy.IPV4_ONLY, leakProtection = true,
                ),
            ),
        )
    }

    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "назначение клиента личного VPN не подтверждено")
}

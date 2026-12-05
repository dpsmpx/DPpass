package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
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
        return Outcome.Success(Json.write(Json.obj(
            "format" to Json.str(FORMAT),
            "version" to Json.num(1),
            "server_public_key" to Json.str(a.serverPublicKey),
            "client_public_key" to Json.str(a.clientPublicKey),
            "slot" to Json.num(a.slot),
            "endpoint" to Json.str(a.endpoint),
            "port" to Json.num(a.port),
            "dns_ipv4" to Json.str(a.dnsIpv4),
        ), pretty = false))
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

    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "назначение клиента личного VPN не подтверждено")
}

package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.storage.PortableArchiveCipher
import java.util.Base64

/** Password-authenticated, role-specific client transfer. No local private
 * key, server token, storage mutation or auto-connect. The fingerprint must
 * be confirmed independently; the envelope does not authenticate its sender.
 */
object PersonalVpnClientBundle {
    const val MAX_TEXT = 8192
    private const val MAX_BYTES = 4096
    private const val PREFIX = "dppass-client-v1:"
    private const val FORMAT = "dppass.personal-vpn-client-bundle"

    class Preview internal constructor(
        val assignment: PersonalVpnClientConfig.Assignment,
        val origin: String,
        val capability: Secret,
        val recovery: Secret?,
    )

    fun seal(
        assignment: PersonalVpnClientConfig.Assignment, origin: String,
        capability: Secret, recovery: Secret?, password: CharArray,
    ): Outcome<String> {
        val public = PersonalVpnClientConfig.encode(assignment).valueOrNull() ?: return refused()
        if (!valid(origin, capability, recovery)) return refused()
        val bytes = Json.write(
            Json.obj(
                "format" to Json.str(FORMAT),
                "version" to Json.num(1),
                "assignment" to Json.parse(public),
                "origin" to Json.str(origin),
                "client_capability" to Json.str(capability.reveal()),
                "client_recovery" to recovery?.let { Json.str(it.reveal()) },
            ),
            pretty = false,
        ).encodeToByteArray()
        try {
            if (bytes.size > MAX_BYTES) return refused()
            val sealed = PortableArchiveCipher.seal(bytes, password)
            val archive = sealed.valueOrNull() ?: return refused()
            return try {
                Outcome.Success(PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(archive))
            } finally { archive.fill(0) }
        } finally { bytes.fill(0) }
    }

    fun open(
        text: String, password: CharArray, clientPublicKey: String,
        expectedServerId: String,
    ): Outcome<Preview> {
        if (text.length !in 1..MAX_TEXT || !text.startsWith(PREFIX) ||
            !expectedServerId.matches(Regex("[a-f0-9]{64}"))
        ) {
            return refused()
        }
        val encoded = text.removePrefix(PREFIX)
        val archive = try { Base64.getUrlDecoder().decode(encoded) } catch (_: IllegalArgumentException) { return refused() }
        try {
            if (archive.size > MAX_BYTES + 52 ||
                Base64.getUrlEncoder().withoutPadding().encodeToString(archive) != encoded
            ) {
                return refused()
            }
            val bytes = PortableArchiveCipher.open(archive, password).valueOrNull() ?: return refused()
            try {
                if (bytes.size !in 1..MAX_BYTES) return refused()
                val root = Json.parse(bytes.decodeToString(throwOnInvalidSequence = true)) as JsonObject
                val fields = setOf("format", "version", "assignment", "origin", "client_capability")
                if (root.fields.keys != fields && root.fields.keys != fields + "client_recovery") return refused()
                if (root["format"] != JsonString(FORMAT) || root["version"] != Json.num(1)) return refused()
                val assignment = PersonalVpnClientConfig.decode(Json.write(checkNotNull(root["assignment"]), pretty = false)).valueOrNull()
                    ?: return refused()
                if (assignment.clientPublicKey != clientPublicKey || assignment.serverId != expectedServerId) return refused()
                val origin = (root["origin"] as JsonString).value
                val token = Secret((root["client_capability"] as JsonString).value)
                val recovery = root["client_recovery"]?.let { Secret((it as JsonString).value) }
                if (!valid(origin, token, recovery)) return refused()
                return Outcome.Success(Preview(assignment, origin, token, recovery))
            } catch (_: Exception) {
                return refused()
            } finally { bytes.fill(0) }
        } finally { archive.fill(0) }
    }

    private fun valid(origin: String, capability: Secret, recovery: Secret?): Boolean =
        PersonalVpnRelayHttps.create(origin, capability) != null &&
            (
                recovery == null || (
                    recovery != capability &&
                        PersonalVpnRendezvousBrokerHttps.validConfiguration(origin, recovery)
                    )
                )

    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "пакет клиента личного VPN не подтверждён")
}

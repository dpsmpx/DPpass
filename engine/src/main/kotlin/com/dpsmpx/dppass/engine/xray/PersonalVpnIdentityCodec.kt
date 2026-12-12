package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonParseException
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret

/** D-156. Only for the encrypted storage boundary, never sharing/export.
 * The caller owns and must wipe the returned plaintext byte array. */
object PersonalVpnIdentityCodec {
    const val FORMAT = "dppass.personal-vpn-identity"

    fun encode(identity: PersonalVpnIdentity): ByteArray = Json.write(
        Json.obj(
            "format" to Json.str(FORMAT),
            "format_version" to Json.num(1),
            "public_key" to Json.str(identity.publicKey),
            "private_key" to Json.str(identity.keyForCompiler()),
        ),
        pretty = false,
    ).encodeToByteArray()

    fun decode(bytes: ByteArray): Outcome<PersonalVpnIdentity> {
        if (bytes.size !in 1..2048) return invalid()
        val root = try {
            Json.parse(bytes.decodeToString(throwOnInvalidSequence = true)) as? JsonObject
        } catch (_: JsonParseException) {
            null
        } catch (_: java.nio.charset.CharacterCodingException) {
            null
        } ?: return invalid()
        if (root.fields.keys != setOf("format", "format_version", "public_key", "private_key") ||
            (root["format"] as? JsonString)?.value != FORMAT ||
            (root["format_version"] as? JsonNumber)?.toIntOrNull() != 1
        ) {
            return invalid()
        }
        val pub = (root["public_key"] as? JsonString)?.value ?: return invalid()
        val key = (root["private_key"] as? JsonString)?.value ?: return invalid()
        return PersonalVpnIdentity.restore(Secret(key), pub)
    }

    private fun invalid() = Outcome.failure(DiagCode.STORAGE_CORRUPTED, "запись идентичности личного VPN не подтверждена")
}

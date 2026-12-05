package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentityCodec
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import java.util.Base64

/** Single explicit paired client profile; encrypted and distinct from the
 * server identity. No auto-create, replacement or portable export. */
class PersonalVpnClientPairStore(private val blobs: EncryptingBlobStore) {
    class Pairing internal constructor(val identity: PersonalVpnIdentity, val assignment: PersonalVpnClientConfig.Assignment)
    @Synchronized fun load(): Outcome<Pairing?> {
        val raw = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.Success(null)
        }
        return try {
            if (raw.size !in 1..8192) return invalid()
            val root = Json.parse(raw.decodeToString(throwOnInvalidSequence = true)) as JsonObject
            if (root.fields.keys != setOf("format", "identity", "assignment") || root["format"] != JsonString("dppass.personal-vpn-client-pair.v1")) return invalid()
            val bytes = Base64.getDecoder().decode((root["identity"] as JsonString).value)
            val identity = try { PersonalVpnIdentityCodec.decode(bytes).valueOrNull() } finally { bytes.fill(0) } ?: return invalid()
            val assignment = PersonalVpnClientConfig.decode((root["assignment"] as JsonString).value).valueOrNull() ?: return invalid()
            if (identity.publicKey != assignment.clientPublicKey) return invalid()
            Outcome.Success(Pairing(identity, assignment))
        } catch (_: Exception) {
            invalid()
        } finally { raw.fill(0) }
    }

    @Synchronized fun pair(identity: PersonalVpnIdentity, assignment: PersonalVpnClientConfig.Assignment, expectedServerId: String): Outcome<Pairing> {
        when (val current = load()) {
            is Outcome.Failure -> return current
            is Outcome.Success -> if (current.value != null) return invalid()
        }
        if (!PersonalVpnClientConfig.encode(assignment).isSuccess ||
            identity.publicKey != assignment.clientPublicKey || assignment.serverId != expectedServerId
        ) return invalid()
        return save(Pairing(identity, assignment))
    }

    @Synchronized fun refresh(verified: PersonalVpnRendezvous.VerifiedAssignment): Outcome<Pairing> {
        val old = when (val r = load()) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return invalid()
        }
        val next = verified.assignment
        if (!verified.fresh() || verified.previous != old.assignment || next.copy(endpoint = old.assignment.endpoint, port = old.assignment.port) != old.assignment) return invalid()
        return save(Pairing(old.identity, next))
    }

    @Synchronized fun forget(clientPublicKey: String, expectedServerId: String): Outcome<Unit> {
        val old = when (val r = load()) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return invalid()
        }
        if (old.identity.publicKey != clientPublicKey || old.assignment.serverId != expectedServerId) return invalid()
        return blobs.delete(KEY)
    }

    private fun save(pairing: Pairing): Outcome<Pairing> {
        val assignment = PersonalVpnClientConfig.encode(pairing.assignment).valueOrNull() ?: return invalid()
        val identity = PersonalVpnIdentityCodec.encode(pairing.identity)
        val raw = try {
            Json.write(Json.obj(
                "format" to Json.str("dppass.personal-vpn-client-pair.v1"),
                "identity" to Json.str(Base64.getEncoder().encodeToString(identity)),
                "assignment" to Json.str(assignment),
            ), pretty = false).encodeToByteArray()
        } finally { identity.fill(0) }
        return try {
            when (val r = blobs.write(KEY, raw)) {
                is Outcome.Failure -> r
                is Outcome.Success -> Outcome.Success(pairing)
            }
        } finally { raw.fill(0) }
    }
    private fun invalid() = Outcome.failure(DiagCode.PAIRING_REFUSED, "сохранённая клиентская пара не подтверждена")
    companion object { const val KEY = "settings/personal-vpn-client-pair" }
}

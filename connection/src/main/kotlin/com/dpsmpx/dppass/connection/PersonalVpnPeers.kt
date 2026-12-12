package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonParseException
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.storage.BlobStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/** D-154. Public peer registry only. No private keys, endpoint or runtime
 * activation. The client creates its own WireGuard key pair. */
data class PersonalVpnPeer(val publicKey: String, val slot: Int) {
    val allowedIpv4: String get() = "10.214.128.$slot/32"
}

data class PersonalVpnRoster(val serverPublicKey: String, val peers: List<PersonalVpnPeer>) {
    val serverId: String get() = Checksums.sha256(Base64.getDecoder().decode(serverPublicKey))
}

/** Separate versioned record. Corruption or identity mismatch never creates
 * a fresh identity, and no secret or invitation is serialized. */
class PersonalVpnPeerStore(private val blobs: BlobStore) {
    fun load(serverPublicKey: String): Outcome<PersonalVpnRoster> {
        val key = WireGuardKeys.canonical(serverPublicKey) ?: return invalid()
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.Success(PersonalVpnRoster(key, emptyList()))
        }
        if (bytes.size > 16_384) return invalid()
        val root = try {
            Json.parse(bytes.decodeToString(throwOnInvalidSequence = true)) as? JsonObject
        } catch (_: JsonParseException) {
            null
        } catch (_: java.nio.charset.CharacterCodingException) {
            null
        } ?: return invalid()
        if (root.fields.keys != setOf("format", "format_version", "server_public_key", "peers") ||
            (root["format"] as? JsonString)?.value != FORMAT ||
            (root["format_version"] as? JsonNumber)?.toIntOrNull() != 1 ||
            (root["server_public_key"] as? JsonString)?.value != key
        ) {
            return invalid()
        }
        val items = (root["peers"] as? JsonArray)?.items ?: return invalid()
        if (items.size > MAX_PEERS) return invalid()
        val peers = ArrayList<PersonalVpnPeer>()
        for (item in items) {
            val obj = item as? JsonObject ?: return invalid()
            if (obj.fields.keys != setOf("public_key", "slot")) return invalid()
            val publicKey = (obj["public_key"] as? JsonString)?.value ?: return invalid()
            val slot = (obj["slot"] as? JsonNumber)?.toIntOrNull() ?: return invalid()
            peers += PersonalVpnPeer(publicKey, slot)
        }
        val roster = PersonalVpnRoster(key, peers.toList())
        return if (valid(roster)) Outcome.Success(roster) else invalid()
    }

    internal fun save(roster: PersonalVpnRoster): Outcome<Unit> {
        if (!valid(roster)) return invalid()
        return blobs.write(
            KEY,
            Json.write(
                Json.obj(
                    "format" to Json.str(FORMAT),
                    "format_version" to Json.num(1),
                    "server_public_key" to Json.str(roster.serverPublicKey),
                    "peers" to Json.arr(
                        roster.peers.map {
                            Json.obj("public_key" to Json.str(it.publicKey), "slot" to Json.num(it.slot))
                        },
                    ),
                ),
                pretty = false,
            ).encodeToByteArray(),
        )
    }

    private fun valid(roster: PersonalVpnRoster): Boolean =
        WireGuardKeys.canonical(roster.serverPublicKey) == roster.serverPublicKey &&
            roster.peers.size <= MAX_PEERS &&
            roster.peers.all {
                WireGuardKeys.canonical(it.publicKey) == it.publicKey &&
                    it.publicKey != roster.serverPublicKey && it.slot in 2..(MAX_PEERS + 1)
            } &&
            roster.peers.distinctBy { it.publicKey }.size == roster.peers.size &&
            roster.peers.distinctBy { it.slot }.size == roster.peers.size

    private fun invalid() = Outcome.failure(DiagCode.STORAGE_CORRUPTED, "реестр личного VPN не подтверждён")

    companion object {
        const val KEY = "settings/personal-vpn-peers"
        const val FORMAT = "dppass.personal-vpn-peers"
        const val MAX_PEERS = 16
    }
}

/** One owner in the application graph. Invitations are local, in-memory,
 * bound to the exact approved public key, and never authenticate a tunnel.
 * Future transport must establish authenticated confidential delivery. */
class PersonalVpnEnrollment(
    private val store: PersonalVpnPeerStore,
    private val serverPublicKey: String,
    private val clock: Clock = Clock.MONOTONIC,
    private val random: SecureRandom = SecureRandom(),
) {
    data class Invitation(val serverId: String, val token: Secret, val lifetimeMillis: Long)
    private data class Pending(val key: String, val digest: ByteArray, val issued: Long, val lifetime: Long)
    private var pending: Pending? = null

    @Synchronized
    fun current(): Outcome<PersonalVpnRoster> = store.load(serverPublicKey)

    /** Explicit owner action; one outstanding invitation, replacement requires cancel. */
    @Synchronized
    fun invite(clientPublicKey: String, lifetimeMillis: Long = 120_000): Outcome<Invitation> {
        val roster = when (val r = current()) {
            is Outcome.Success -> r.value
            is Outcome.Failure -> return r
        }
        val key = WireGuardKeys.canonical(clientPublicKey) ?: return refused()
        if (key == roster.serverPublicKey || roster.peers.any { it.publicKey == key } ||
            lifetimeMillis !in 1_000..300_000
        ) {
            return refused()
        }
        if (roster.peers.size >= PersonalVpnPeerStore.MAX_PEERS) return limit()
        val now = clock.nowMillis()
        if (live(now) != null) return refused()
        val raw = ByteArray(32).also(random::nextBytes)
        val token = try {
            Base64.getUrlEncoder().withoutPadding().encodeToString(raw)
        } finally {
            raw.fill(0)
        }
        pending = Pending(key, digest(token), now, lifetimeMillis)
        return Outcome.Success(Invitation(roster.serverId, Secret(token), lifetimeMillis))
    }

    @Synchronized
    fun cancelInvitation() {
        pending?.digest?.fill(0)
        pending = null
    }

    /** Caller must have obtained token and key through the approved secure
     * enrollment channel. Only a committed roster admits the public key;
     * the backend must still authenticate the WireGuard handshake. */
    @Synchronized
    fun redeem(clientPublicKey: String, token: String): Outcome<PersonalVpnPeer> {
        val entry = live(clock.nowMillis()) ?: return refused()
        val key = WireGuardKeys.canonical(clientPublicKey) ?: return refused()
        if (key != entry.key || token.length != 43 || !TOKEN.matches(token)) return refused()
        val presented = digest(token)
        val matches = try { MessageDigest.isEqual(presented, entry.digest) } finally { presented.fill(0) }
        if (!matches) return refused()
        return admit(key)
    }

    /** Explicit local owner action, not a remote enrollment endpoint.
     * The owner checks the full public key on the client device. */
    @Synchronized
    fun approveLocal(clientPublicKey: String): Outcome<PersonalVpnPeer> {
        val key = WireGuardKeys.canonical(clientPublicKey) ?: return refused()
        if (live(clock.nowMillis()) != null) return refused()
        return admit(key)
    }

    private fun admit(key: String): Outcome<PersonalVpnPeer> {
        val roster = when (val r = current()) {
            is Outcome.Success -> r.value
            is Outcome.Failure -> return r
        }
        if (key == roster.serverPublicKey || roster.peers.any { it.publicKey == key }) return refused()
        val slot = (2..(PersonalVpnPeerStore.MAX_PEERS + 1)).firstOrNull { candidate ->
            roster.peers.none { it.slot == candidate }
        } ?: return limit()
        val peer = PersonalVpnPeer(key, slot)
        return when (val result = store.save(roster.copy(peers = roster.peers + peer))) {
            is Outcome.Failure -> result
            is Outcome.Success -> {
                cancelInvitation()
                Outcome.Success(peer)
            }
        }
    }

    /** Persist removal first. Runtime application/confirmed disconnect is
     * a separate operation and must not be inferred from this result. */
    @Synchronized
    fun revoke(clientPublicKey: String): Outcome<Unit> {
        val key = WireGuardKeys.canonical(clientPublicKey) ?: return refused()
        val roster = when (val r = current()) {
            is Outcome.Success -> r.value
            is Outcome.Failure -> return r
        }
        if (roster.peers.none { it.publicKey == key }) return refused()
        return store.save(roster.copy(peers = roster.peers.filterNot { it.publicKey == key }))
    }

    private fun live(now: Long): Pending? {
        val entry = pending ?: return null
        if (now < entry.issued || now - entry.issued >= entry.lifetime) {
            cancelInvitation()
            return null
        }
        return entry
    }

    private fun digest(token: String): ByteArray = MessageDigest.getInstance("SHA-256").digest(token.encodeToByteArray())
    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "приглашение личного VPN не подтверждено")
    private fun limit() = Outcome.failure(DiagCode.LIMIT_EXCEEDED, "достигнут предел клиентов личного VPN")

    private companion object {
        val TOKEN = Regex("[A-Za-z0-9_-]{43}")
    }
}

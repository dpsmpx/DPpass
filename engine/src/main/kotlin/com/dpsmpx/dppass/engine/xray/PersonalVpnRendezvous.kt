package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * D-168: pair-bound challenge/response over an untrusted mailbox.
 * Request exposes public keys and random challenge, not credentials.
 * Response is confidential and authentic to this paired client.
 * Static DH does not provide forward secrecy for rendezvous metadata;
 * WireGuard session keys and handshake remain independent.
 */
object PersonalVpnRendezvous {
    const val REQUEST_BYTES = 129
    const val MAX_RESPONSE = 2304
    const val LIFETIME_MS = 30_000L
    private const val PREFIX_BYTES = 97
    private val context = "DPpass personal rendezvous v1".encodeToByteArray()

    class ClientRequest internal constructor(
        internal val identity: PersonalVpnIdentity,
        internal val pinned: PersonalVpnClientConfig.Assignment,
        private val request: ByteArray,
        private val clock: Clock,
        private val issued: Long,
    ) {
        private var consumed = false
        fun wire(): ByteArray = request.copyOf()

        /** One challenge, one response. Failed verification is terminal;
         * create a fresh challenge rather than retrying stale ciphertext. */
        @Synchronized
        fun complete(response: ByteArray): Outcome<VerifiedAssignment> {
            if (consumed) return refused()
            consumed = true
            val started = clock.nowMillis()
            if (!withinLifetime(issued, issued, started) || response.size !in 30..MAX_RESPONSE || response[0] != 1.toByte()) return refused()
            val key = derive(identity, pinned.serverPublicKey, pinned.serverPublicKey, pinned.clientPublicKey, "response") ?: return refused()
            return try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, response.copyOfRange(1, 13)))
                cipher.updateAAD(request)
                val plain = cipher.doFinal(response, 13, response.size - 13)
                try {
                    val decoded = PersonalVpnClientConfig.decode(plain.decodeToString(throwOnInvalidSequence = true)).valueOrNull()
                        ?: return refused()
                    // Only endpoint/port may move. No silent identity, slot or DNS change.
                    if (decoded.copy(endpoint = pinned.endpoint, port = pinned.port) != pinned) return refused()
                    val completed = clock.nowMillis()
                    if (!withinLifetime(issued, started, completed)) return refused()
                    Outcome.Success(VerifiedAssignment(decoded, pinned, clock, issued, completed))
                } finally { plain.fill(0) }
            } catch (_: GeneralSecurityException) {
                refused()
            } catch (_: java.nio.charset.CharacterCodingException) {
                refused()
            } finally { key.fill(0) }
        }
    }

    class VerifiedAssignment internal constructor(
        val assignment: PersonalVpnClientConfig.Assignment,
        val previous: PersonalVpnClientConfig.Assignment,
        private val clock: Clock,
        private val issued: Long,
        completed: Long = issued,
    ) {
        private var lastObserved = completed
        private var retired = false

        /** Shared by the recovery planner and pair store; an observed expiry
         * or rollback is terminal, even if a later clock reading looks valid. */
        @Synchronized
        fun fresh(): Boolean {
            if (retired) return false
            val now = clock.nowMillis()
            if (!withinLifetime(issued, lastObserved, now)) {
                retired = true
                return false
            }
            lastObserved = now
            return true
        }

        fun issuedAtOrAfter(monotonicMillis: Long): Boolean = issued >= monotonicMillis
    }

    // Ordering first prevents a backward wrap from appearing as a small
    // positive elapsed duration. A negative origin is valid for monotonic time.
    private fun withinLifetime(issued: Long, previous: Long, now: Long): Boolean =
        now >= previous && now >= issued && now - issued in 0L until LIFETIME_MS

    fun begin(
        client: PersonalVpnIdentity,
        pinned: PersonalVpnClientConfig.Assignment,
        independentlyVerifiedServerId: String,
        clock: Clock = Clock.MONOTONIC,
        random: SecureRandom = SecureRandom(),
    ): Outcome<ClientRequest> {
        if (!PersonalVpnClientConfig.encode(pinned).isSuccess ||
            pinned.clientPublicKey != client.publicKey || pinned.serverId != independentlyVerifiedServerId
        ) {
            return refused()
        }
        val key = derive(client, pinned.serverPublicKey, pinned.serverPublicKey, pinned.clientPublicKey, "request") ?: return refused()
        return try {
            val prefix = byteArrayOf(1) + Base64.getDecoder().decode(pinned.serverPublicKey) +
                Base64.getDecoder().decode(client.publicKey) + ByteArray(32).also(random::nextBytes)
            Outcome.Success(ClientRequest(client, pinned, prefix + mac(key, prefix), clock, clock.nowMillis()))
        } catch (_: GeneralSecurityException) {
            refused()
        } finally { key.fill(0) }
    }

    /** Untrusted lookup hint only. The caller must consult the live roster
     * and answer verifies the request MAC and both identities again. */
    fun requestedClient(request: ByteArray): String? {
        if (request.size != REQUEST_BYTES || request[0] != 1.toByte()) return null
        return Base64.getEncoder().encodeToString(request.copyOfRange(33, 65))
    }

    fun answer(
        server: PersonalVpnIdentity,
        approved: PersonalVpnClientConfig.Assignment,
        request: ByteArray,
        random: SecureRandom = SecureRandom(),
    ): Outcome<ByteArray> {
        if (request.size != REQUEST_BYTES) return refused()
        val raw = request.copyOf()
        if (requestedClient(raw) != approved.clientPublicKey ||
            approved.serverPublicKey != server.publicKey || !PersonalVpnClientConfig.encode(approved).isSuccess ||
            !MessageDigest.isEqual(raw.copyOfRange(1, 33), Base64.getDecoder().decode(server.publicKey))
        ) {
            return refused()
        }
        val key = derive(server, approved.clientPublicKey, approved.serverPublicKey, approved.clientPublicKey, "request") ?: return refused()
        val authenticated = try {
            MessageDigest.isEqual(mac(key, raw.copyOfRange(0, PREFIX_BYTES)), raw.copyOfRange(PREFIX_BYTES, REQUEST_BYTES))
        } catch (_: GeneralSecurityException) {
            false
        } finally { key.fill(0) }
        if (!authenticated) return refused()
        val plaintext = PersonalVpnClientConfig.encode(approved).valueOrNull()?.encodeToByteArray() ?: return refused()
        val responseKey = derive(server, approved.clientPublicKey, approved.serverPublicKey, approved.clientPublicKey, "response")
        if (responseKey == null) {
            plaintext.fill(0)
            return refused()
        }
        return try {
            val nonce = ByteArray(12).also(random::nextBytes)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(responseKey, "AES"), GCMParameterSpec(128, nonce))
            cipher.updateAAD(raw)
            Outcome.Success(byteArrayOf(1) + nonce + cipher.doFinal(plaintext))
        } catch (_: GeneralSecurityException) {
            refused()
        } finally {
            responseKey.fill(0)
            plaintext.fill(0)
        }
    }

    /** RFC 5869 extract+expand with fixed role-separated info and ordered
     * public identities. Separate key for request MAC and response AEAD. */
    private fun derive(identity: PersonalVpnIdentity, remote: String, server: String, client: String, purpose: String): ByteArray? {
        val shared = identity.rendezvousShared(remote) ?: return null
        return try {
            val prk = mac(context, shared)
            try {
                mac(
                    prk,
                    context + byteArrayOf(0) + purpose.encodeToByteArray() + byteArrayOf(0) +
                        Base64.getDecoder().decode(server) + Base64.getDecoder().decode(client) + byteArrayOf(1),
                )
            } finally { prk.fill(0) }
        } catch (_: GeneralSecurityException) {
            null
        } finally { shared.fill(0) }
    }

    private fun mac(key: ByteArray, bytes: ByteArray): ByteArray = Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256"))
        doFinal(bytes)
    }

    private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "rendezvous не подтверждён")
}

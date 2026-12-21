package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import javax.crypto.KeyAgreement

/** D-155. Use platform X25519, not a local curve implementation. Generic
 * JCA types work on older Android; missing providers fail closed. */
class PersonalVpnIdentity private constructor(val publicKey: String, private val privateKey: Secret) {
    internal fun keyForCompiler(): String = privateKey.reveal()

    /** Separate domain-specific KDF consumes this DH result. Never expose
     * it as a credential or reuse it directly as an encryption key. */
    internal fun rendezvousShared(peer: String): ByteArray? {
        if (WireGuardKeys.canonical(peer) != peer || peer == publicKey) return null
        val scalar = Base64.getDecoder().decode(keyForCompiler())
        val encoded = privatePrefix + scalar
        val peerEncoded = publicPrefix + Base64.getDecoder().decode(peer)
        return try {
            val factory = KeyFactory.getInstance("X25519")
            val agreement = KeyAgreement.getInstance("X25519")
            agreement.init(factory.generatePrivate(PKCS8EncodedKeySpec(encoded)))
            agreement.doPhase(factory.generatePublic(X509EncodedKeySpec(peerEncoded)), true)
            agreement.generateSecret().let { shared ->
                if (shared.size != 32 || shared.all { it == 0.toByte() }) {
                    shared.fill(0)
                    null
                } else {
                    shared
                }
            }
        } catch (_: GeneralSecurityException) {
            null
        } finally {
            scalar.fill(0)
            encoded.fill(0)
            peerEncoded.fill(0)
        }
    }

    companion object {
        // RFC 8410: X25519 OID 1.3.101.110; PKCS#8 private scalar and SPKI
        // public base point (u=9, little endian). No provider-specific APIs.
        private val privatePrefix = byteArrayOf(0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20)
        private val publicPrefix = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00)

        fun generate(random: SecureRandom = SecureRandom()): Outcome<PersonalVpnIdentity> {
            val scalar = ByteArray(32).also(random::nextBytes)
            // WireGuard canonical private scalar.
            scalar[0] = (scalar[0].toInt() and 248).toByte()
            scalar[31] = ((scalar[31].toInt() and 127) or 64).toByte()
            return try { derive(scalar) } finally { scalar.fill(0) }
        }

        /** Recompute the public key. An imported identity cannot lie about
         * which private key owns a previously enrolled roster. */
        fun restore(privateKey: Secret, expectedPublicKey: String): Outcome<PersonalVpnIdentity> {
            val canonical = WireGuardKeys.canonical(privateKey.reveal()) ?: return invalid()
            val expected = WireGuardKeys.canonical(expectedPublicKey) ?: return invalid()
            val scalar = Base64.getDecoder().decode(canonical)
            return try {
                when (val result = derive(scalar)) {
                    is Outcome.Failure -> result
                    is Outcome.Success -> if (result.value.publicKey == expected) result else invalid()
                }
            } finally { scalar.fill(0) }
        }

        private fun derive(scalar: ByteArray): Outcome<PersonalVpnIdentity> {
            val encoded = privatePrefix + scalar
            val base = publicPrefix + ByteArray(32).apply { this[0] = 9 }
            return try {
                val factory = KeyFactory.getInstance("X25519")
                val privateHandle = factory.generatePrivate(PKCS8EncodedKeySpec(encoded))
                val agreement = KeyAgreement.getInstance("X25519")
                agreement.init(privateHandle)
                agreement.doPhase(factory.generatePublic(X509EncodedKeySpec(base)), true)
                val publicBytes = agreement.generateSecret()
                try {
                    if (publicBytes.size != 32 || publicBytes.all { it == 0.toByte() }) {
                        invalid()
                    } else {
                        Outcome.Success(
                            PersonalVpnIdentity(
                                Base64.getEncoder().encodeToString(publicBytes),
                                Secret(Base64.getEncoder().encodeToString(scalar)),
                            ),
                        )
                    }
                } finally { publicBytes.fill(0) }
            } catch (_: GeneralSecurityException) {
                Outcome.failure(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "провайдер X25519 недоступен")
            } finally { encoded.fill(0) }
        }

        private fun invalid() = Outcome.failure(DiagCode.PAIRING_REFUSED, "идентичность WireGuard не подтверждена")
    }
}

/** No CompiledConfig/ProxyEngine conversion. The only output is a lab
 * document, never accepted by the ordinary bridge inbound policy. */
object PersonalVpnLabCompiler {
    data class Peer(val publicKey: String, val slot: Int)
    class Document internal constructor(val payload: Secret)

    fun compile(identity: PersonalVpnIdentity, peers: List<Peer>, port: Int): Outcome<Document> {
        if (port !in 1024..65535) return Outcome.failure(DiagCode.PORT_INVALID, "порт стенда вне диапазона")
        val snapshot = peers.toList()
        if (snapshot.isEmpty() || snapshot.size > 16 ||
            snapshot.any {
                WireGuardKeys.canonical(it.publicKey) != it.publicKey ||
                    it.publicKey == identity.publicKey || it.slot !in 2..17
            } ||
            snapshot.distinctBy { it.publicKey }.size != snapshot.size ||
            snapshot.distinctBy { it.slot }.size != snapshot.size
        ) {
            return Outcome.failure(DiagCode.PAIRING_REFUSED, "реестр WireGuard для стенда не подтверждён")
        }
        val inbound = Json.obj(
            "tag" to Json.str("personal-vpn-lab"),
            "listen" to Json.str("127.0.0.1"),
            "port" to Json.num(port),
            "protocol" to Json.str("wireguard"),
            "settings" to Json.obj(
                "secretKey" to Json.str(identity.keyForCompiler()),
                "address" to Json.strings(listOf("10.214.128.1")),
                "mtu" to Json.num(1420),
                "noKernelTun" to Json.bool(true),
                "peers" to Json.arr(
                    snapshot.sortedBy { it.slot }.map {
                        Json.obj(
                            "publicKey" to Json.str(it.publicKey),
                            "allowedIPs" to Json.strings(listOf("10.214.128.${it.slot}/32")),
                            "email" to Json.str("peer-${it.slot}"),
                        )
                    },
                ),
            ),
        )
        // Block every packet (including DNS and IPv6); no freedom fallback.
        val root = Json.obj(
            "log" to Json.obj("loglevel" to Json.str("none")),
            "inbounds" to Json.arr(listOf(inbound)),
            "outbounds" to Json.arr(listOf(Json.obj("tag" to Json.str("block"), "protocol" to Json.str("blackhole")))),
        )
        return Outcome.Success(Document(Secret(Json.write(root, pretty = false))))
    }
}

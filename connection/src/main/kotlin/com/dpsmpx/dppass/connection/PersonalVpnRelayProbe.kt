package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.Secret
import java.net.URL
import java.security.SecureRandom
import javax.net.ssl.HttpsURLConnection

/** One explicit HTTPS diagnostic, not WireGuard reachability.
 * A null result deliberately conflates bad credentials, TLS/network
 * failure, old server, expiry and rate limiting. No retry.
 */
class PersonalVpnRelayProbe private constructor(
    private val origin: String,
    private val credential: Secret,
    private val open: (URL) -> HttpsURLConnection,
) {
    class Result(val attached: Boolean, val peerAttached: Boolean, val elapsedMillis: Long)

    fun check(current: () -> Boolean = { true }): Result? {
        if (!current()) return null
        val uri = PersonalVpnRendezvousBrokerHttps.originUri(origin) ?: return null
        val nonce = ByteArray(REQUEST_BYTES).also(SecureRandom()::nextBytes)
        nonce[0] = 1
        val start = Clock.MONOTONIC.nowMillis()
        val reply = rendezvousPost(
            uri.resolve(PersonalVpnRelayApi.PROBE).toURL(), credential, nonce,
            RESPONSE_BYTES, RESPONSE_BYTES, false, Clock.MONOTONIC, current, open,
        )
        val elapsed = Clock.MONOTONIC.nowMillis() - start
        if (!current() || elapsed < 0 || reply.status != 200) return null
        val body = reply.body()
        if (body.size != RESPONSE_BYTES || !body.copyOfRange(0, REQUEST_BYTES).contentEquals(nonce) ||
            body[REQUEST_BYTES].toInt() !in 0..1 || body[REQUEST_BYTES + 1].toInt() !in 0..1
        ) {
            return null
        }
        return Result(body[REQUEST_BYTES] == 1.toByte(), body[REQUEST_BYTES + 1] == 1.toByte(), elapsed)
    }

    companion object {
        const val REQUEST_BYTES = 17
        const val RESPONSE_BYTES = 19

        fun createBound(origin: String, credential: Secret, open: (URL) -> HttpsURLConnection): PersonalVpnRelayProbe? =
            if (PersonalVpnRendezvousBrokerHttps.validConfiguration(origin, credential)) {
                PersonalVpnRelayProbe(origin, credential, open)
            } else {
                null
            }

        fun create(origin: String, credential: Secret): PersonalVpnRelayProbe? =
            createBound(origin, credential) { it.openConnection() as HttpsURLConnection }
    }
}

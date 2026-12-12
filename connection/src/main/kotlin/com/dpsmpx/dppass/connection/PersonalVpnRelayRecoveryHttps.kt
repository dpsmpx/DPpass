package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.Secret
import java.net.URL
import javax.net.ssl.HttpsURLConnection

/** One explicit issuance operation, not a tunnel. Bind the HTTP opener
 * to the selected physical network with normal TLS validation. A lost
 * response may already have retired the previous credential; never retry
 * inside this operation. Recovery does not extend the pair lifetime.
 */
class PersonalVpnRelayRecoveryHttps private constructor(
    private val origin: String,
    private val recovery: Secret,
    private val open: (URL) -> HttpsURLConnection,
) {
    fun renew(current: () -> Boolean): Secret? {
        if (!current()) return null
        val uri = PersonalVpnRendezvousBrokerHttps.originUri(origin) ?: return null
        val response = rendezvousPost(
            uri.resolve(PersonalVpnRelayApi.RENEW).toURL(), recovery,
            byteArrayOf(1), 43, 43, false, Clock.MONOTONIC, current, open,
        )
        if (!current() || response.status != 200) return null
        val bytes = response.body()
        return try {
            if (bytes.size != 43 || bytes.any { b ->
                    val c = b.toInt()
                    c !in 65..90 && c !in 97..122 && c !in 48..57 && c != 45 && c != 95
                }
            ) {
                null
            } else {
                Secret(bytes.decodeToString()).takeIf { tokenDigest(it) != null }
            }
        } finally { bytes.fill(0) }
    }

    companion object {
        fun createBound(origin: String, recovery: Secret, open: (URL) -> HttpsURLConnection): PersonalVpnRelayRecoveryHttps? =
            if (PersonalVpnRendezvousBrokerHttps.validConfiguration(origin, recovery)) {
                PersonalVpnRelayRecoveryHttps(origin, recovery, open)
            } else {
                null
            }
    }
}

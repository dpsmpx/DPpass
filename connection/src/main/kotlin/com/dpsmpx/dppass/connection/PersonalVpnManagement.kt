package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.EncryptingBlobStore

/** D-157: one graph-owned local management boundary. No listener or key export.
 * Re-read the identity and roster for each operation; never cache a revoked peer. */
class PersonalVpnManagement(blobs: EncryptingBlobStore) {
    private val identities = PersonalVpnIdentityStore(blobs)
    private val peers = PersonalVpnPeerStore(blobs)

    @Synchronized
    fun inspect(): Outcome<PersonalVpnRoster?> = when (val identity = identities.load()) {
        is Outcome.Failure -> identity
        is Outcome.Success -> if (identity.value == null) {
            Outcome.Success(null)
        } else {
            peers.load(checkNotNull(identity.value).publicKey)
        }
    }

    @Synchronized
    fun initialize(): Outcome<PersonalVpnRoster> = when (val identity = identities.initialize()) {
        is Outcome.Failure -> identity
        is Outcome.Success -> peers.load(identity.value.publicKey)
    }

    @Synchronized
    fun approveLocal(publicKey: String): Outcome<PersonalVpnRoster> = change { it.approveLocal(publicKey) }

    @Synchronized
    fun revoke(publicKey: String): Outcome<PersonalVpnRoster> = change { it.revoke(publicKey) }

    private fun change(action: (PersonalVpnEnrollment) -> Outcome<*>): Outcome<PersonalVpnRoster> {
        val identity = when (val result = identities.load()) {
            is Outcome.Failure -> return result
            is Outcome.Success -> result.value ?: return Outcome.failure(
                DiagCode.PAIRING_REFUSED, "личный VPN ещё не инициализирован",
            )
        }
        val enrollment = PersonalVpnEnrollment(peers, identity.publicKey)
        return when (val result = action(enrollment)) {
            is Outcome.Failure -> result
            is Outcome.Success -> enrollment.current()
        }
    }
}

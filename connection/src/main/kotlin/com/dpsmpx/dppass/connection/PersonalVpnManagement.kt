package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import com.dpsmpx.dppass.storage.EncryptingBlobStore

/** D-157: one graph-owned local management boundary. No listener or key export.
 * Re-read the identity and roster for each operation; never cache a revoked peer. */
class PersonalVpnManagement(blobs: EncryptingBlobStore) {
    private val identities = PersonalVpnIdentityStore(blobs)
    private val peers = PersonalVpnPeerStore(blobs)

    // Process-only token for one graph-owned management instance. A local
    // mutation invalidates replies prepared from the previous roster.
    private var rendezvousGeneration = Any()

    @Synchronized internal fun rendezvousGeneration(): Any = rendezvousGeneration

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
        is Outcome.Success -> {
            rendezvousGeneration = Any()
            peers.load(identity.value.publicKey)
        }
    }

    @Synchronized
    fun approveLocal(publicKey: String): Outcome<PersonalVpnRoster> = change { it.approveLocal(publicKey) }

    @Synchronized
    fun revoke(publicKey: String): Outcome<PersonalVpnRoster> = change { it.revoke(publicKey) }

    /** Issue public parameters only for a currently approved key.
     * Endpoint and DNS are owner-provided draft values, not verified reachability. */
    @Synchronized
    fun clientAssignment(publicKey: String, endpoint: String, port: Int, dnsIpv4: String): Outcome<String> {
        val roster = when (val r = inspect()) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value
        } ?: return Outcome.failure(DiagCode.PAIRING_REFUSED, "личный VPN ещё не инициализирован")
        val peer = roster.peers.singleOrNull { it.publicKey == publicKey }
            ?: return Outcome.failure(DiagCode.PAIRING_REFUSED, "ключ клиента не разрешён")
        return PersonalVpnClientConfig.encode(
            PersonalVpnClientConfig.Assignment(
                roster.serverPublicKey, peer.publicKey, peer.slot, endpoint, port, dnsIpv4,
            ),
        )
    }

    /** Caller holds the exclusive platform storage lease for the entire worker lifetime. */
    @Synchronized
    fun protectedPlan(
        port: Int, targets: List<PersonalVpnProtectedEgressCompiler.Target>, listenIpv4: String? = null,
        relayOnly: Boolean = false,
        dualIngress: Boolean = false,
    ): Outcome<PersonalVpnProtectedEgressCompiler.Document> {
        val identity = when (val result = identities.load()) {
            is Outcome.Failure -> return result
            is Outcome.Success -> result.value ?: return Outcome.failure(DiagCode.PAIRING_REFUSED, "личный VPN ещё не инициализирован")
        }
        val roster = when (val result = peers.load(identity.publicKey)) {
            is Outcome.Failure -> return result
            is Outcome.Success -> result.value
        }
        return PersonalVpnLabPlan.compileProtected(identity, roster, port, targets, listenIpv4, relayOnly, dualIngress)
    }

    /** Used only after a confirmed stop under the exclusive generation
     * lease. Slot identity is read from the unchanged committed roster. */
    @Synchronized
    fun revokeSlotAfterStop(slot: Int): Outcome<PersonalVpnRoster> {
        val roster = when (val r = inspect()) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value
        } ?: return Outcome.failure(DiagCode.PAIRING_REFUSED, "личный VPN ещё не инициализирован")
        val key = roster.peers.singleOrNull { it.slot == slot }?.publicKey
            ?: return Outcome.failure(DiagCode.PAIRING_REFUSED, "слот клиента не найден")
        return revoke(key)
    }

    /** Endpoint supplied by the trusted generation owner, not the mailbox.
     * Authentication and approval are repeated against the live registry. */
    @Synchronized
    fun answerRendezvous(request: ByteArray, endpoint: String, port: Int, dnsIpv4: String): Outcome<ByteArray> {
        if (request.size != PersonalVpnRendezvous.REQUEST_BYTES) return Outcome.failure(DiagCode.PAIRING_REFUSED, "rendezvous не подтверждён")
        val wire = request.copyOf()
        val clientKey = PersonalVpnRendezvous.requestedClient(wire)
            ?: return Outcome.failure(DiagCode.PAIRING_REFUSED, "rendezvous не подтверждён")
        val identity = when (val r = identities.load()) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.failure(DiagCode.PAIRING_REFUSED, "rendezvous не подтверждён")
        }
        val roster = when (val r = peers.load(identity.publicKey)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value
        }
        val peer = roster.peers.singleOrNull { it.publicKey == clientKey }
            ?: return Outcome.failure(DiagCode.PAIRING_REFUSED, "rendezvous не подтверждён")
        val assignment = PersonalVpnClientConfig.Assignment(identity.publicKey, peer.publicKey, peer.slot, endpoint, port, dnsIpv4)
        return PersonalVpnRendezvous.answer(identity, assignment, wire)
    }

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
            is Outcome.Success -> {
                rendezvousGeneration = Any()
                enrollment.current()
            }
        }
    }
}

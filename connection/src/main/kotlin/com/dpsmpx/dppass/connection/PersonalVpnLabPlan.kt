package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnLabCompiler
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler

/** D-155: only a roster bound to the exact identity can form a lab plan.
 * This is not a network launch or admission credential. */
object PersonalVpnLabPlan {
    fun compile(identity: PersonalVpnIdentity, roster: PersonalVpnRoster, port: Int): Outcome<PersonalVpnLabCompiler.Document> {
        if (identity.publicKey != roster.serverPublicKey) {
            return Outcome.failure(DiagCode.PAIRING_REFUSED, "реестр принадлежит другой идентичности WireGuard")
        }
        return PersonalVpnLabCompiler.compile(identity, roster.peers.map { PersonalVpnLabCompiler.Peer(it.publicKey, it.slot) }, port)
    }

    /** Same identity binding for the explicit protected-egress document. */
    fun compileProtected(
        identity: PersonalVpnIdentity,
        roster: PersonalVpnRoster,
        port: Int,
        targets: List<PersonalVpnProtectedEgressCompiler.Target>,
        listenIpv4: String? = null,
        relayOnly: Boolean = false,
        dualIngress: Boolean = false,
    ): Outcome<PersonalVpnProtectedEgressCompiler.Document> {
        if (identity.publicKey != roster.serverPublicKey) {
            return Outcome.failure(DiagCode.PAIRING_REFUSED, "реестр принадлежит другой идентичности WireGuard")
        }
        return PersonalVpnProtectedEgressCompiler.compile(
            identity, roster.peers.map { PersonalVpnLabCompiler.Peer(it.publicKey, it.slot) }, port, targets, listenIpv4, relayOnly, dualIngress,
        )
    }
}

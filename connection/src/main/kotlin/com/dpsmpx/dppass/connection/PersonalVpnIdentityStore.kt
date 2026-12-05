package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentityCodec
import com.dpsmpx.dppass.storage.EncryptingBlobStore

/** D-156. Single graph owner; constructor requires the encrypted boundary.
 * Reading is non-creating; initialization is an explicit user operation.
 * No reset/rotation or repair on missing, corrupt or inaccessible data. */
class PersonalVpnIdentityStore(private val blobs: EncryptingBlobStore) {
    @Synchronized
    fun load(): Outcome<PersonalVpnIdentity?> {
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return when (val roster = blobs.read(PersonalVpnPeerStore.KEY)) {
                is Outcome.Failure -> roster
                is Outcome.Success -> {
                    val remaining = roster.value
                    if (remaining == null) {
                        Outcome.Success(null)
                    } else {
                        remaining.fill(0)
                        Outcome.failure(DiagCode.STORAGE_CORRUPTED, "реестр сохранился, идентичность личного VPN отсутствует")
                    }
                }
            }
        }
        return try {
            when (val r = PersonalVpnIdentityCodec.decode(bytes)) {
                is Outcome.Failure -> r
                is Outcome.Success -> when (val roster = PersonalVpnPeerStore(blobs).load(r.value.publicKey)) {
                    is Outcome.Failure -> roster
                    is Outcome.Success -> r
                }
            }
        } finally { bytes.fill(0) }
    }

    @Synchronized
    fun initialize(): Outcome<PersonalVpnIdentity> {
        when (val existing = load()) {
            is Outcome.Failure -> return existing
            is Outcome.Success -> existing.value?.let { return Outcome.Success(it) }
        }
        // A surviving registry is proof this was not a fresh installation.
        when (val r = blobs.read(PersonalVpnPeerStore.KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value?.let {
                it.fill(0)
                return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "реестр сохранился, идентичность личного VPN отсутствует")
            }
        }
        val identity = when (val r = PersonalVpnIdentity.generate()) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value
        }
        val bytes = PersonalVpnIdentityCodec.encode(identity)
        return try {
            when (val result = blobs.write(KEY, bytes)) {
                is Outcome.Failure -> result
                is Outcome.Success -> Outcome.Success(identity)
            }
        } finally { bytes.fill(0) }
    }

    companion object {
        const val KEY = "settings/personal-vpn-identity"
    }
}

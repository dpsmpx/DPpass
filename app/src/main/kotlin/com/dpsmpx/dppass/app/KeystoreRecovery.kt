package com.dpsmpx.dppass.app

/** Deliberately narrow policy: only a direct, positively identified permanent
 * invalidation of the platform wrapping key authorizes its removal. */
internal object KeystoreRecovery {
    fun prepare(
        probe: () -> Unit,
        permanentlyInvalid: (Exception) -> Boolean,
        removeInvalid: () -> Unit,
        createReplacement: () -> Unit,
    ) {
        try {
            probe()
            return
        } catch (e: Exception) {
            if (!permanentlyInvalid(e)) throw e
        }
        removeInvalid()
        createReplacement()
    }
}

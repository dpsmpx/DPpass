package com.dpsmpx.dppass.tunnel

/** Владелец fd с момента establish: старый TUN закрывается только после появления нового. */
class TunnelOwner {
    @Volatile
    private var handle: TunnelHandle? = null

    @Volatile
    private var uncertainClose = false

    val present: Boolean get() = handle != null
    val closeUncertain: Boolean get() = uncertainClose

    @Synchronized
    fun replace(next: TunnelHandle?) {
        check(!uncertainClose) { "TUN closure not confirmed" }
        val previous = handle
        handle = next
        if (previous !== next) previous?.close()
    }

    fun close() = replace(null)

    /** Personal VPN: a throwing close is not proof of descriptor retirement.
     * Do not retry an ambiguous fd close (the number could be reused). */
    @Synchronized
    fun closeConfirmed(): Boolean {
        if (uncertainClose) return false
        val owned = handle ?: return true
        try {
            owned.close()
        } catch (_: Exception) {
            uncertainClose = true
            return false
        }
        handle = null
        return true
    }
}

package com.dpsmpx.dppass.connection

/** Separate, local, opt-in transport. Unknown persisted values fail closed. */
enum class Zapret2Backend(val wire: String) {
    OFF("off"),
    VPN_SERVICE("vpnservice"),
    ROOT_SOCKET_AUTO("root-socket-auto-test"),
    ROOT_PACKET("root-packet-wsize"),
    ;

    val rooted: Boolean get() = this == ROOT_SOCKET_AUTO || this == ROOT_PACKET
    val vpn: Boolean get() = this == VPN_SERVICE

    companion object {
        fun of(value: String?): Zapret2Backend = entries.firstOrNull { it.wire == value } ?: OFF

        /** Read old preferences without assigning newly changed ROOT choices permission to start. */
        fun stored(value: String?): Zapret2Backend = when (value) {
            "byedpi-vpn" -> VPN_SERVICE
            else -> of(value)
        }

        /** An active local choice wins. Missing, unknown or OFF history
         * selects the unprivileged default, never ROOT. */
        fun preferredLocal(active: Zapret2Backend, remembered: String?): Zapret2Backend =
            active.takeUnless { it == OFF }
                ?: when (remembered) {
                    "root", "byedpi-root", "root-socket" -> ROOT_SOCKET_AUTO
                    else -> stored(remembered).takeUnless { it == OFF }
                }
                ?: VPN_SERVICE

        /** Returning to a remembered privileged executor is still an
         * explicit ROOT transition, never an implicit fallback. */
        fun requiresRootConfirmation(current: Zapret2Backend, requested: Zapret2Backend): Boolean =
            requested.rooted && requested != current
    }
}

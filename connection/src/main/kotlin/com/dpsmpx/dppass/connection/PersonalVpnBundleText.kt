package com.dpsmpx.dppass.connection

import java.util.Base64

/** Unauthenticated routing hint only. The role-specific encrypted
 * decoder still checks the password, schema and local identity.
 */
object PersonalVpnBundleText {
    enum class Role { CLIENT, SERVER }
    const val MAX_TEXT = 8192
    const val MAX_QR_TEXT = 2048
    private const val CLIENT_PREFIX = "dppass-client-v1:"
    private const val SERVER_PREFIX = "dppass-server-v1:"

    /** Reserve the entire namespace, including unsupported versions. */
    fun candidate(text: String): Boolean =
        text.trimStart().let { it.startsWith("dppass-client-") || it.startsWith("dppass-server-") }

    fun role(text: String): Role? {
        if (text.length !in 1..MAX_TEXT) return null
        val (role, prefix) = when {
            text.startsWith(CLIENT_PREFIX) -> Role.CLIENT to CLIENT_PREFIX
            text.startsWith(SERVER_PREFIX) -> Role.SERVER to SERVER_PREFIX
            else -> return null
        }
        val payload = text.removePrefix(prefix)
        val bytes = try { Base64.getUrlDecoder().decode(payload) } catch (_: IllegalArgumentException) { return null }
        return try {
            if (bytes.size !in 53..4148 ||
                !bytes.copyOfRange(0, 8).contentEquals("DPPSUB01".encodeToByteArray()) ||
                Base64.getUrlEncoder().withoutPadding().encodeToString(bytes) != payload
            ) {
                null
            } else {
                role
            }
        } finally { bytes.fill(0) }
    }
}

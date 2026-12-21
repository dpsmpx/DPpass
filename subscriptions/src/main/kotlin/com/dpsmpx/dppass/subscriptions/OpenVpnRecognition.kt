package com.dpsmpx.dppass.subscriptions

/** Format recognition only. No configuration is loaded, executed or connected. */
internal object OpenVpnRecognition {
    private val firstOptions = setOf(
        "client", "tls-client", "dev", "dev-type", "proto", "remote", "nobind",
        "persist-key", "persist-tun", "resolv-retry", "auth", "cipher", "data-ciphers",
        "remote-cert-tls", "verb", "ca", "cert", "key", "auth-user-pass", "pull",
        "connect-retry", "setenv", "explicit-exit-notify", "reneg-sec",
    )
    private val inlineTags = setOf("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "pkcs12", "auth-user-pass")

    fun looksLike(text: String): Boolean {
        var started = false
        var block: String? = null
        var client = false
        var remote = false
        var device = false
        var protocol = false
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (block != null) {
                if (line == "</$block>") block = null
                continue
            }
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            val tag = line.removePrefix("<").removeSuffix(">")
            if (line == "<$tag>" && tag in inlineTags) {
                started = true
                block = tag
                continue
            }
            val option = line.takeWhile { !it.isWhitespace() }
            val argument = line.drop(option.length).trim()
            if (!started && option !in firstOptions) return false
            started = true
            when (option) {
                "client", "tls-client" -> if (argument.isEmpty() || argument.startsWith("#") || argument.startsWith(";")) client = true
                "remote" -> if (argument.isNotEmpty() && !argument.startsWith("#") && !argument.startsWith(";")) remote = true
                "dev", "dev-type" -> {
                    val value = argument.takeWhile { !it.isWhitespace() }
                    if (value == "tun" || value == "tap") device = true
                }
                "proto" -> {
                    val value = argument.takeWhile { !it.isWhitespace() }
                    if (value in setOf("udp", "udp4", "udp6", "tcp", "tcp-client", "tcp4-client", "tcp6-client")) protocol = true
                }
            }
        }
        // Client/remote is the old explicit signature. Also recognize common
        // standalone profiles without client shorthand, but not a remote line alone.
        return block == null && remote && (client || (device && protocol))
    }
}

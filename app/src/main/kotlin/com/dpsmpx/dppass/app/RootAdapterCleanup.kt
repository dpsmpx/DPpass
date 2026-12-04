package com.dpsmpx.dppass.app

/** Recovery for retired ROOT processes with proven same-boot orphan ownership. */
internal object RootAdapterCleanup {
    private const val BYEDPI_RULE = "-p tcp -m owner ! --uid-owner 0 -m addrtype ! --dst-type LOCAL -m multiport --dports 80,443 " +
        "-m comment --comment dppass-byedpi -j REDIRECT --to-ports 40529"
    private const val ZAPRET_TCP = "-p tcp -m mark ! --mark 0x40000000/0x40000000 -m multiport --dports 80,443 -j NFQUEUE --queue-num 20529 --queue-bypass"
    private const val ZAPRET_UDP = "-p udp -m mark ! --mark 0x40000000/0x40000000 --dport 443 -j NFQUEUE --queue-num 20529 --queue-bypass"

    fun retired(directory: String): String? = when (directory) {
        RootLifecycleTransaction.BYEDPI_DIRECTORY -> script(
            directory, RootFirewallCleanup.Kind.SOCKET, listOf(BYEDPI_RULE),
            "watch.sh", "ciadpi", listOf("pid", "pid6"),
        )
        RootLifecycleTransaction.ZAPRET_DIRECTORY -> script(
            directory, RootFirewallCleanup.Kind.PACKET, listOf(ZAPRET_TCP, ZAPRET_UDP),
            "watchdog.sh", "nfqws2", listOf("pid"),
        )
        else -> null
    }

    private fun script(
        root: String, kind: RootFirewallCleanup.Kind, rules: List<String>,
        watchdog: String, executable: String, names: List<String>,
    ): String =
        buildString {
            appendLine("set +e")
            appendLine(RootFirewallCleanup.remove(kind, "iptables", rules))
            appendLine(
                RootFirewallCleanup.remove(
                    kind, "ip6tables", rules,
                    optional = true, intentFile = "$root/ipv6.intent",
                ),
            )
            appendLine(RootPidfdCleanup.stopWatchdog(root, "$root/$watchdog", requirePidfd = true))
            for (name in names) appendLine(RootPidfdCleanup.stopExecutable(root, name, "$root/$executable", requirePidfd = true))
            appendLine("exit 0")
        }
}

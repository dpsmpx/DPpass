package com.dpsmpx.dppass.app

/** Независимые очереди исходящего pass и входящего диагностического wsize. */
internal class RootPacketRules(directory: String) {
    private val intent = "$directory/ipv6.intent"
    private val output4 = outputRules("169.254.0.0/16")
    private val output6 = outputRules("fe80::/10")
    private val input4 = inputRules("169.254.0.0/16")
    private val input6 = inputRules("fe80::/10")
    private val kind = RootFirewallCleanup.Kind.ROOT_PACKET

    private fun target(queue: Int) =
        "-m comment --comment dppass-root-packet -j NFQUEUE --queue-num $queue --queue-bypass"

    private fun outputRules(linkLocal: String): List<String> {
        val scope = "-m owner ! --uid-owner 0 -m addrtype --dst-type UNICAST ! -d $linkLocal"
        return listOf(
            "-p tcp $scope -m multiport --dports 80,443 ${target(QUEUE)}",
            "-p udp $scope --dport 443 ${target(QUEUE)}",
        )
    }

    // INPUT cannot use the OUTPUT owner match. The explicit debug profile
    // covers local replies, not forwarded traffic or loopback.
    private fun inputRules(linkLocal: String): List<String> = listOf(80, 443).map { port ->
        "-p tcp ! -i lo -m addrtype --src-type UNICAST --dst-type LOCAL ! -s $linkLocal " +
            "--sport $port --tcp-flags SYN,ACK,FIN,RST SYN,ACK " +
            "-m conntrack --ctstate ESTABLISHED --ctdir REPLY --ctproto tcp --ctorigdstport $port " +
            target(WINDOW_QUEUE)
    }

    private fun commands(ipv6: Boolean, action: String): List<String> {
        val prefix = if (ipv6) "ip6tables" else "iptables"
        return (if (ipv6) output6 else output4).map { "$prefix -t mangle $action OUTPUT $it" } +
            (if (ipv6) input6 else input4).map { "$prefix -t mangle $action INPUT $it" }
    }

    /** -C не создаёт правило. Отсутствующее правило возвращает 1. */
    fun probe(ipv6: Boolean): String = commands(ipv6, "-C").joinToString("\n") {
        "$it\ncase \"\$?\" in 0|1) : ;; 2|3) exit $UNSUPPORTED ;; *) exit 1 ;; esac"
    }

    fun install(enableIpv6: Boolean): String = buildString {
        for (command in commands(false, "-I")) appendLine("$command || exit 1")
        if (enableIpv6) {
            appendLine(RootFirewallCleanup.markIntent(intent))
            for (command in commands(true, "-I")) appendLine("$command || exit 1")
        }
        appendLine(healthy(enableIpv6) + " || exit 1")
    }

    fun healthy(enableIpv6: Boolean): String {
        val base = commands(false, "-C")
        if (!enableIpv6) return base.joinToString(" && ")
        val marker = "'" + intent.replace("'", "'\\''") + "'"
        return (
            base + listOf("test ! -L $marker", "test -f $marker", "test \"\$(cat $marker)\" = v1") +
                commands(true, "-C")
            ).joinToString(" && ")
    }

    // Both chains must be proven clean before the listeners can stop. Keep
    // the IPv6 intent until both IPv6 listings have confirmed absence.
    fun remove(): String = listOf(
        RootFirewallCleanup.remove(kind, "iptables", input4, chain = RootFirewallCleanup.Chain.INPUT),
        RootFirewallCleanup.remove(
            kind, "ip6tables", input6, optional = true, intentFile = intent,
            chain = RootFirewallCleanup.Chain.INPUT, retireIntent = false,
        ),
        RootFirewallCleanup.remove(kind, "iptables", output4),
        RootFirewallCleanup.remove(kind, "ip6tables", output6, optional = true, intentFile = intent),
    ).joinToString("\n")

    companion object {
        const val QUEUE = 46192
        const val WINDOW_QUEUE = 46193
        const val WINDOW = 4096
        const val UNSUPPORTED = 42
    }
}

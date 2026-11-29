package com.dpsmpx.dppass.app

/** Собственные правила исходящего трафика для эксперимента ROOT Packet. */
internal class RootPacketRules(directory: String) {
    private val intent = "$directory/ipv6.intent"
    private val ipv4 = rules("169.254.0.0/16")
    private val ipv6 = rules("fe80::/10")
    private val kind = RootFirewallCleanup.Kind.ROOT_PACKET

    private fun rules(linkLocal: String): List<String> {
        val scope = "-m owner ! --uid-owner 0 -m addrtype --dst-type UNICAST ! -d $linkLocal"
        val target = "-m comment --comment dppass-root-packet -j NFQUEUE --queue-num $QUEUE --queue-bypass"
        return listOf(
            "-p tcp $scope -m multiport --dports 80,443 $target",
            "-p udp $scope --dport 443 $target",
        )
    }

    /** -C не создаёт правило. Отсутствующее правило возвращает 1. */
    fun probe(ipv6: Boolean): String {
        val prefix = if (ipv6) "ip6tables" else "iptables"
        return (if (ipv6) this.ipv6 else ipv4).joinToString("\n") { rule ->
            "$prefix -t mangle -C OUTPUT $rule\n" +
                "case \"\$?\" in 0|1) : ;; 2|3) exit $UNSUPPORTED ;; *) exit 1 ;; esac"
        }
    }

    fun install(enableIpv6: Boolean): String = buildString {
        for (rule in ipv4) appendLine("iptables -t mangle -I OUTPUT $rule || exit 1")
        if (enableIpv6) {
            appendLine(RootFirewallCleanup.markIntent(intent))
            for (rule in ipv6) appendLine("ip6tables -t mangle -I OUTPUT $rule || exit 1")
        }
        appendLine(healthy(enableIpv6) + " || exit 1")
    }

    fun healthy(enableIpv6: Boolean): String {
        val base = ipv4.map { "iptables -t mangle -C OUTPUT $it" }
        if (!enableIpv6) return base.joinToString(" && ")
        val marker = "'" + intent.replace("'", "'\\''") + "'"
        return (base + listOf("test ! -L $marker", "test -f $marker", "test \"\$(cat $marker)\" = v1") +
            ipv6.map { "ip6tables -t mangle -C OUTPUT $it" }).joinToString(" && ")
    }

    fun remove(): String = listOf(
        RootFirewallCleanup.remove(kind, "iptables", ipv4),
        RootFirewallCleanup.remove(kind, "ip6tables", ipv6, optional = true, intentFile = intent),
    ).joinToString("\n")

    companion object {
        const val QUEUE = 46192
        const val UNSUPPORTED = 42
    }
}

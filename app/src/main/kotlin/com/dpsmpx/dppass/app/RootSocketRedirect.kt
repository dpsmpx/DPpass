package com.dpsmpx.dppass.app

/** Правила только для локального исходящего TCP, поддерживаемого помощником. */
internal class RootSocketRedirect(directory: String, port: Int) {
    private val intent = "$directory/ipv6.intent"
    private val ipv4 = rule("169.254.0.0/16", port)
    private val ipv6 = rule("fe80::/10", port)

    init {
        require(port in 1..65535)
    }

    // Собственные соединения помощника исключает UID. Тип UNICAST
    // исключает локальные адреса, broadcast и multicast. Link-local
    // дополнительно исключается по диапазону, как в помощнике.
    private fun rule(linkLocal: String, port: Int): String =
        "-p tcp -m owner ! --uid-owner 0 -m addrtype --dst-type UNICAST ! -d $linkLocal " +
            "-m multiport --dports 80,443 -m comment --comment dppass-root-socket -j REDIRECT --to-ports $port"

    /** Проверка без установки правила. Код 1 у -C допустим для отсутствующего правила. */
    fun probeIpv6(): String = """
        ip6tables -t nat -C OUTPUT $ipv6
        case "${'$'}?" in
            0|1) exit 0 ;;
            2|3) exit $IPV6_RULE_UNSUPPORTED ;;
            *) exit 1 ;;
        esac
    """.trimIndent()

    /** Вызывается под блокировкой после подтверждения всех слушателей. */
    fun install(enableIpv6: Boolean): String = buildString {
        appendLine("iptables -t nat -I OUTPUT $ipv4 || exit 1")
        appendLine("iptables -t nat -C OUTPUT $ipv4 || exit 1")
        if (enableIpv6) {
            appendLine(RootFirewallCleanup.markIntent(intent))
            appendLine("ip6tables -t nat -I OUTPUT $ipv6 || exit 1")
            appendLine("ip6tables -t nat -C OUTPUT $ipv6 || exit 1")
        }
    }

    fun healthy(enableIpv6: Boolean): String {
        val checkIpv4 = "iptables -t nat -C OUTPUT $ipv4"
        if (!enableIpv6) return checkIpv4
        val marker = "'" + intent.replace("'", "'\\''") + "'"
        return "$checkIpv4 && test ! -L $marker && test -f $marker && " +
            "test \"\$(cat $marker)\" = v1 && ip6tables -t nat -C OUTPUT $ipv6"
    }

    /** Пока снятие правила не подтверждено, слушатели остаются доступны. */
    fun remove(): String = listOf(
        RootFirewallCleanup.remove(RootFirewallCleanup.Kind.ROOT_SOCKET, "iptables", listOf(ipv4)),
        RootFirewallCleanup.remove(
            RootFirewallCleanup.Kind.ROOT_SOCKET, "ip6tables", listOf(ipv6),
            optional = true, intentFile = intent,
        ),
    ).joinToString("\n")

    companion object {
        const val IPV6_RULE_UNSUPPORTED = 42
    }
}

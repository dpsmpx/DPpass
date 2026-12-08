package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret

/** D-159. Limited first egress contract; not a launch authorization.
 * The native worker independently validates these fields and requires
 * socket protection. No platform code may infer readiness from this result. */
object PersonalVpnProtectedEgressCompiler {
    enum class Transport(val wire: String) { TCP("tcp"), UDP("udp") }
    data class Target(val ip: String, val port: Int, val transport: Transport, val dns: Boolean = false)
    class Document internal constructor(val payload: Secret)

    const val MAX_TARGETS = 32

    fun compile(
        identity: PersonalVpnIdentity,
        peers: List<PersonalVpnLabCompiler.Peer>,
        listenPort: Int,
        targets: List<Target>,
        listenIpv4: String? = null,
        relayOnly: Boolean = false,
        dualIngress: Boolean = false,
    ): Outcome<Document> {
        val snapshot = targets.toList()
        if ((dualIngress && (relayOnly || listenIpv4 == null || peers.size != 1)) ||
            (relayOnly && (listenIpv4 != null || peers.size != 1)) || (listenIpv4 != null && !isLanIpv4(listenIpv4)) ||
            snapshot.isEmpty() || snapshot.size > MAX_TARGETS ||
            snapshot.any { !isPublicIpv4(it.ip) || it.port !in 1..65535 || it.dns != (it.port == 53) } ||
            snapshot.distinct().size != snapshot.size
        ) {
            return Outcome.failure(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "выход личного VPN не подтверждён")
        }
        val lab = when (val r = PersonalVpnLabCompiler.compile(identity, peers, listenPort)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value
        }
        val root = Json.obj(
            "version" to Json.num(
                if (dualIngress) {
                    4
                } else if (relayOnly) {
                    3
                } else if (listenIpv4 == null) {
                    1
                } else {
                    2
                },
            ),
            "listen_ipv4" to listenIpv4?.let(Json::str),
            "lab" to Json.parse(lab.payload.reveal()),
            "targets" to Json.arr(
                snapshot.map {
                    Json.obj(
                        "ip" to Json.str(it.ip),
                        "port" to Json.num(it.port),
                        "network" to Json.str(it.transport.wire),
                        "dns" to Json.bool(it.dns),
                    )
                },
            ),
        )
        return Outcome.Success(Document(Secret(Json.write(root, pretty = false))))
    }

    /** Strict numeric input: never a resolver call, URL or mapped IPv6. */
    private fun ipv4(value: String): Long? {
        val parts = value.split('.')
        if (parts.size != 4) return null
        var address = 0L
        for (part in parts) {
            if (part.isEmpty() || part.length > 3 || part.any { it !in '0'..'9' }) return null
            val octet = part.toIntOrNull() ?: return null
            if (octet !in 0..255 || octet.toString() != part) return null
            address = (address shl 8) or octet.toLong()
        }
        return address
    }

    private val blocked = listOf(
        "0.0.0.0" to 8, "10.0.0.0" to 8, "100.64.0.0" to 10, "127.0.0.0" to 8,
        "169.254.0.0" to 16, "172.16.0.0" to 12, "192.0.0.0" to 24, "192.0.2.0" to 24,
        "192.88.99.0" to 24, "192.168.0.0" to 16, "198.18.0.0" to 15, "198.51.100.0" to 24,
        "203.0.113.0" to 24, "224.0.0.0" to 4, "240.0.0.0" to 4,
    ).map { (ip, bits) -> checkNotNull(ipv4(ip)) to (32 - bits) }

    fun isLanIpv4(value: String): Boolean {
        val ip = ipv4(value) ?: return false
        if ((ip ushr 8) == (checkNotNull(ipv4("10.214.128.0")) ushr 8)) return false
        return (ip ushr 24) == 10L || (ip ushr 20) == 0xAC1L || (ip ushr 16) == 0xC0A8L
    }

    /** Explicit single destination per line, never a hostname or range.
     * DNS is configured separately and occupies two slots in the policy. */
    fun parseAdditionalTargets(raw: String): Outcome<List<Target>> {
        if (raw.length > 4096) return invalidTargets()
        val out = ArrayList<Target>()
        for (line in raw.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }) {
            val match = Regex("([0-9.]+):([0-9]{1,5})/(tcp|udp)").matchEntire(line) ?: return invalidTargets()
            val (ip, portText, transport) = match.destructured
            val port = portText.toIntOrNull() ?: return invalidTargets()
            if (!isPublicIpv4(ip) || port !in 1..65535 || port == 53 || port.toString() != portText) return invalidTargets()
            out += Target(ip, port, if (transport == "tcp") Transport.TCP else Transport.UDP)
            if (out.size > MAX_TARGETS - 2) return invalidTargets()
        }
        if (out.distinct().size != out.size) return invalidTargets()
        return Outcome.Success(out.toList())
    }

    private fun invalidTargets() = Outcome.failure(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "некорректный список точных назначений")

    fun isPublicIpv4(value: String): Boolean {
        val ip = ipv4(value) ?: return false
        return blocked.none { (prefix, shift) -> (ip ushr shift) == (prefix ushr shift) }
    }
}

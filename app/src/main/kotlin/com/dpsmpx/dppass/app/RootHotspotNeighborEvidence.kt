package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.IpAddress

/**
 * B4 read-only IPv4 or IPv6 neighbour-cache observation for a sole local-only
 * downstream interface. This is NOT a Wi-Fi association/client count,
 * AP ownership proof, or a reachability/isolation test.
 * Only aggregate counts may leave this observer; never log raw rows.
 */
internal object RootHotspotNeighborEvidence {
    private const val MAX_OUTPUT = 256 * 1024
    private const val MAX_ROWS = 4096
    private val ifaceName = Regex("[a-zA-Z0-9_][a-zA-Z0-9_-]{0,14}")
    private val mac = Regex("[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}")
    private val states = setOf(
        "REACHABLE", "STALE", "DELAY", "PROBE", "FAILED",
        "INCOMPLETE", "PERMANENT", "NOARP", "NONE",
    )
    private val flags = setOf("router", "proxy", "extern_learn", "offload", "managed", "extern_valid")

    enum class Family { IPV4, IPV6 }

    data class Counts(val entries: Int, val reachable: Int) {
        init { require(entries in 0..MAX_ROWS && reachable in 0..entries) }
    }

    private data class Entry(val address: String, val state: String, val lladdr: String?, val flags: Set<String>)

    private val ipv6Literal = Regex("[0-9a-fA-F:]{2,39}")

    private fun address(value: String, family: Family): String? = when (family) {
        Family.IPV4 -> IpAddress.parseV4(value)?.toString()
        Family.IPV6 -> if (ipv6Literal.matches(value)) IpAddress.parseV6(value)?.toString() else null
    }

    // Only the narrow numeric iproute2-style output is admitted. Unknown OEM
    // formats, duplicate keys and partial rows are unavailable, never zero.
    private fun parse(raw: String, target: String, family: Family): Set<Entry>? {
        if (!ifaceName.matches(target) || target == "lo" || raw.length > MAX_OUTPUT ||
            raw.any { it == '\u0000' || it == '\r' }
        ) {
            return null
        }
        if (raw.isEmpty()) return emptySet()
        if (!raw.endsWith('\n')) return null
        val rows = raw.dropLast(1).split('\n')
        if (rows.size > MAX_ROWS) return null
        val keys = mutableSetOf<Pair<String, String>>()
        val entries = mutableSetOf<Entry>()
        for (row in rows) {
            val words = row.trim().split(Regex("\\s+"))
            if (words.size < 4 || words[1] != "dev" || !ifaceName.matches(words[2])) return null
            val address = address(words[0], family) ?: return null
            if (!keys.add(words[2] to address)) return null
            val state = words.last()
            if (state !in states) return null
            var lladdr: String? = null
            val observedFlags = mutableSetOf<String>()
            var i = 3
            while (i < words.lastIndex) {
                val word = words[i++]
                if (word == "lladdr") {
                    if (lladdr != null || i >= words.lastIndex || !mac.matches(words[i])) return null
                    lladdr = words[i++].lowercase(java.util.Locale.ROOT)
                } else if (word !in flags || !observedFlags.add(word)) {
                    return null
                }
            }
            if (state == "REACHABLE" && lladdr == null) return null
            if (words[2] == target) entries += Entry(address, state, lladdr, observedFlags.toSet())
        }
        return entries
    }

    /** Compare complete target entries, not just equal counts, and bracket
     * the two reads with stable tether state and matching topology.
     * This narrows races but is not atomic; it never creates traffic. */
    fun observe(
        before: RootHotspotTetherState.Snapshot,
        topology: RootHotspotInterfaceEvidence.Inventory,
        read: () -> RootCommandRunner.CompleteResult,
        afterTopology: () -> RootHotspotInterfaceEvidence.Inventory?,
        afterTether: () -> RootHotspotTetherState.Snapshot?,
        family: Family = Family.IPV4,
    ): Counts? = try {
        sample(before, topology, read, afterTopology, afterTether, family)
    } catch (_: InterruptedException) {
        Thread.currentThread().interrupt()
        null
    } catch (_: Exception) { null }

    private fun sample(
        before: RootHotspotTetherState.Snapshot,
        topology: RootHotspotInterfaceEvidence.Inventory,
        read: () -> RootCommandRunner.CompleteResult,
        afterTopology: () -> RootHotspotInterfaceEvidence.Inventory?,
        afterTether: () -> RootHotspotTetherState.Snapshot?,
        family: Family,
    ): Counts? {
        val target = before.isolatedLocalOnly ?: return null
        if (topology.indexOf(target) == null || topology.ipv4(target).isEmpty()) return null
        fun entries(): Set<Entry>? {
            val result = read()
            return if (result.exitCode == 0) parse(result.stdout, target, family) else null
        }
        val first = entries() ?: return null
        val second = entries() ?: return null
        if (first != second) return null
        val after = afterTopology() ?: return null
        if (!topology.sameTopology(after) || before != afterTether()) return null
        return Counts(first.size, first.count { it.state == "REACHABLE" })
    }
}

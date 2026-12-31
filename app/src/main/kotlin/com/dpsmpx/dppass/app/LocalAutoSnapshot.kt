package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.engine.Zapret2ProbeCatalog

internal enum class LocalAutoExecutor(val backend: Zapret2Backend) {
    VPN(Zapret2Backend.VPN_SERVICE),
    ROOT_SOCKET(Zapret2Backend.ROOT_SOCKET_AUTO),
    ;

    fun methods(transport: LocalAutoTransport): List<String> = when (this) {
        VPN -> when (transport) {
            LocalAutoTransport.TLS -> Zapret2ProbeCatalog.modelTcpMethods + "pass"
            LocalAutoTransport.HTTP -> methods(LocalAutoTransport.TLS).filterNot { it == "split-1" || it == "tlsrec-split" }
            LocalAutoTransport.QUIC -> Zapret2ProbeCatalog.modelQuicMethods
        }
        ROOT_SOCKET -> if (transport == LocalAutoTransport.QUIC) emptyList() else listOf("split", "pass")
    }

    companion object {
        fun of(backend: Zapret2Backend?): LocalAutoExecutor? = entries.firstOrNull { it.backend == backend }
    }
}

internal enum class LocalAutoTransport(val wire: String) {
    TLS("1"),
    HTTP("2"),
    QUIC("3"),
}

internal data class LocalAutoMethod(
    val transport: LocalAutoTransport,
    val method: String,
    val delivered: Long = 0L,
    val timedOut: Long = 0L,
) {
    val observed: Boolean get() = delivered != 0L || timedOut != 0L
}

/** Counts describe transport observations, with one terminal result per admitted flow. */
internal data class LocalAutoSnapshot(
    val executor: LocalAutoExecutor,
    val generation: Long,
    val rows: List<LocalAutoMethod>,
) {
    fun since(baseline: LocalAutoSnapshot): LocalAutoSnapshot? {
        if (executor != baseline.executor || generation < baseline.generation || baseline.generation < 0L) return null
        if (rows.size != baseline.rows.size) return null
        val reset = generation > baseline.generation
        val difference = rows.zip(baseline.rows) { now, before ->
            if (now.transport != before.transport || now.method != before.method ||
                now.delivered < 0L || now.timedOut < 0L || before.delivered < 0L || before.timedOut < 0L ||
                (!reset && (now.delivered < before.delivered || now.timedOut < before.timedOut))
            ) {
                return null
            }
            if (reset) now else now.copy(delivered = now.delivered - before.delivered, timedOut = now.timedOut - before.timedOut)
        }
        return copy(rows = difference)
    }

    /** Only complete, canonical catalogues may be published as evidence. */
    fun validFor(expected: LocalAutoExecutor): Boolean =
        executor == expected && generation > 0L && since(empty(expected, generation)) != null

    fun withRootObservations(counts: Map<RootSocketObservationKey, RootSocketObservationCounts>): LocalAutoSnapshot {
        require(validFor(LocalAutoExecutor.ROOT_SOCKET))
        for ((key, value) in counts) {
            require(key.family == 4 || key.family == 6)
            require(rows.any { it.transport.name == key.transport && it.method == key.method })
            require(value.delivered >= 0 && value.firstReplyTimeouts >= 0)
        }
        return copy(
            rows = rows.map { row ->
                counts.entries.filter { (key, _) -> key.transport == row.transport.name && key.method == row.method }
                    .fold(row) { total, (_, value) ->
                        total.copy(
                            delivered = minOf(total.delivered, Long.MAX_VALUE - value.delivered) + value.delivered,
                            timedOut = minOf(total.timedOut, Long.MAX_VALUE - value.firstReplyTimeouts) + value.firstReplyTimeouts,
                        )
                    }
            },
        )
    }

    companion object {
        fun empty(executor: LocalAutoExecutor, generation: Long = 0L): LocalAutoSnapshot = LocalAutoSnapshot(
            executor, generation,
            LocalAutoTransport.entries.flatMap { transport ->
                executor.methods(transport).map { method -> LocalAutoMethod(transport, method) }
            },
        )

        fun decodeVpn(wire: ByteArray): LocalAutoSnapshot? {
            if (wire.size !in 1..4096 || wire.last() != '\n'.code.toByte()) return null
            // The wire contract contains ASCII identifiers and decimal counters only.
            if (wire.any { it.toInt() !in 0..127 }) return null
            val lines = wire.decodeToString().dropLast(1).split('\n')
            val catalogue = empty(LocalAutoExecutor.VPN)
            if (lines.size != catalogue.rows.size + 1) return null
            val header = lines.first().split('\t')
            if (header.size != 2 || header[0] != "1") return null
            val generation = header[1].decimal()?.takeIf { it > 0 } ?: return null
            val rows = catalogue.rows.mapIndexed { index, expected ->
                val fields = lines[index + 1].split('\t')
                if (fields.size != 4 || fields[0] != expected.transport.wire || fields[1] != expected.method) return null
                val delivered = fields[2].decimal() ?: return null
                val timedOut = fields[3].decimal() ?: return null
                expected.copy(delivered = delivered, timedOut = timedOut)
            }
            return LocalAutoSnapshot(LocalAutoExecutor.VPN, generation, rows)
        }

        private fun String.decimal(): Long? = toLongOrNull()?.takeIf { it >= 0L && it.toString() == this }
    }
}

/** Session-owned counter baseline and high-water mark. A missing or stale
 * observation is not a reset. Only a strictly newer generation may reset counts.
 */
internal class LocalAutoSessionEvidence(initial: LocalAutoSnapshot?) {
    private var baseline = initial?.takeIf(::valid)
    private var latest = baseline

    fun observe(sample: LocalAutoSnapshot?): LocalAutoSnapshot? {
        if (sample == null || !valid(sample)) return null
        val previous = latest
        if (previous == null) {
            baseline = sample
            latest = sample
            return null
        }
        if (sample.since(previous) == null) return null
        val origin = checkNotNull(baseline)
        val evidence = sample.since(origin) ?: return null
        if (sample.generation > previous.generation) {
            baseline = LocalAutoSnapshot.empty(sample.executor, sample.generation)
        }
        latest = sample
        return evidence
    }

    private fun valid(sample: LocalAutoSnapshot): Boolean = sample.validFor(LocalAutoExecutor.VPN)
}

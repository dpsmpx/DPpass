package com.dpsmpx.dppass.app

import org.json.JSONObject
import java.nio.ByteBuffer

/** Дельта принятых записей журнала, не число всех соединений и не проверка контента. */
internal data class RootSocketObservationKey(val family: Int, val transport: String, val method: String)
internal data class RootSocketObservationCounts(val delivered: Int = 0, val firstReplyTimeouts: Int = 0)

/** Один владелец ROOT хранит независимые курсоры обучения и диагностики. */
internal class RootSocketModelLearning(initial: ByteArray?) {
    private var model = initial
    private val consumed = LongArray(2)
    private val reported = LongArray(2)

    /** Замена из интерфейса закрывает поколение, даже если формат тот же. */
    fun updateModel(current: ByteArray?): Boolean {
        if (model.contentEquals(current)) return false
        model = current
        return true
    }

    fun consume(
        epoch: RootSocketTrainingEpoch,
        evidence: String,
        train: (ByteArray, String, ByteArray) -> ByteArray,
        report: ((Map<RootSocketObservationKey, RootSocketObservationCounts>) -> Boolean)? = null,
        commit: (expected: ByteArray, updated: ByteArray) -> Boolean,
    ) {
        val expected = model
        if (expected == null && report == null) return
        if (evidence.isEmpty()) return
        // At most two bounded snapshots, with family prefixes and newlines.
        // Reject oversized input before splitting or allocating the JSON batch.
        require(evidence.length <= 2 * (MAX_SNAPSHOT_BYTES + 2))
        require(evidence.endsWith('\n'))
        val lines = evidence.dropLast(1).split('\n', limit = 3)
        require(lines.size <= 2)
        val next = consumed.copyOf()
        val nextReported = reported.copyOf()
        val counts = linkedMapOf<RootSocketObservationKey, RootSocketObservationCounts>()
        val received = BooleanArray(2)
        val batch = ByteBuffer.allocate(2 * MAX_OBSERVATIONS * 11)
        for (line in lines) {
            val family = when {
                line.startsWith("4 ") -> 0
                line.startsWith("6 ") -> 1
                else -> error("ROOT Socket: неизвестный источник наблюдений")
            }
            require(!received[family])
            received[family] = true
            val json = line.substring(2)
            require(ModelJsonPreflight.accepts(json.encodeToByteArray(), MAX_SNAPSHOT_BYTES - 1, snapshotFields))
            val snapshot = JSONObject(json)
            require(snapshot.keys().asSequence().toSet() == snapshotFields)
            require(snapshot.integer("version") == 2L && snapshot.integer("executor") == 2L)
            val session = snapshot.get("session") as? String
            val generation = snapshot.integer("generation")
            val network = snapshot.get("network") as? String
            require(session != null && generation > 0 && network != null && network in networks)
            if (session != epoch.session || generation != epoch.generation || network != epoch.network) continue

            val observations = snapshot.getJSONArray("observations")
            require(observations.length() in 1..MAX_OBSERVATIONS)
            var previous = 0L
            repeat(observations.length()) { index ->
                val entry = observations.getJSONObject(index)
                require(entry.keys().asSequence().toSet() == observationFields)
                val sequence = entry.integer("sequence")
                val transport = entry.integer("transport")
                val method = entry.get("method") as? String
                val downstream = entry.integer("downstream_bytes")
                val timeout = entry.get("first_reply_timeout") as? Boolean
                require(
                    sequence > previous && transport in 1L..2L && method != null && method in methods &&
                        timeout != null && (if (timeout) downstream == 0L else downstream > 0L),
                )
                previous = sequence
                if (report != null && sequence > reported[family]) {
                    val key = RootSocketObservationKey(
                        if (family == 0) 4 else 6,
                        if (transport == 1L) "TLS" else "HTTP", requireNotNull(method),
                    )
                    val previousCounts = counts[key] ?: RootSocketObservationCounts()
                    counts[key] = if (timeout == true) {
                        previousCounts.copy(firstReplyTimeouts = previousCounts.firstReplyTimeouts + 1)
                    } else {
                        previousCounts.copy(delivered = previousCounts.delivered + 1)
                    }
                }
                if (expected != null && sequence > consumed[family]) {
                    batch.put(transport.toByte())
                    batch.put((if (method == "split") 1 else 2).toByte())
                    batch.put((if (timeout == true) 2 else 1).toByte())
                    batch.putLong(downstream)
                }
            }
            next[family] = maxOf(next[family], previous)
            nextReported[family] = maxOf(nextReported[family], previous)
        }
        // Publish only after the entire snapshot passes validation. Failed
        // storage commits must not duplicate the diagnostic counters.
        if (report != null && counts.isNotEmpty() && report(counts)) nextReported.copyInto(reported)
        if (expected == null || next.contentEquals(consumed)) return
        val update = if (batch.position() == 0) {
            byteArrayOf()
        } else {
            train(expected, epoch.network, batch.array().copyOf(batch.position()))
        }
        if (commit(expected, update)) {
            if (update.isNotEmpty()) model = update
            next.copyInto(consumed)
        }
    }

    private fun JSONObject.integer(key: String): Long = when (val value = get(key)) {
        is Int -> value.toLong()
        is Long -> value
        else -> throw IllegalArgumentException("ROOT Socket: ожидалось целое число")
    }

    companion object {
        const val MAX_SNAPSHOT_BYTES = 16 * 1024
        private const val MAX_OBSERVATIONS = 64
        private val networks = setOf("MOBILE", "WIFI", "OTHER")
        private val methods = setOf("split", "pass")
        private val snapshotFields = setOf("version", "executor", "session", "generation", "network", "observations")
        private val observationFields = setOf("sequence", "transport", "method", "downstream_bytes", "first_reply_timeout")
    }
}

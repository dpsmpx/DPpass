package com.dpsmpx.dppass.app

import java.nio.ByteBuffer
import org.json.JSONObject

/** Один владелец ROOT хранит курсор каждого слушателя до остановки. */
internal class RootSocketModelLearning(initial: ByteArray?) {
    private var model = initial
    private val consumed = LongArray(2)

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
        commit: (expected: ByteArray, updated: ByteArray) -> Boolean,
    ) {
        val expected = model ?: return
        if (evidence.isEmpty()) return
        require(evidence.endsWith('\n'))
        val lines = evidence.dropLast(1).split('\n', limit = 3)
        require(lines.size <= 2)
        val next = consumed.copyOf()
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
                require(sequence > previous && transport in 1L..2L && method != null && method in methods &&
                    timeout != null && (if (timeout) downstream == 0L else downstream > 0L))
                previous = sequence
                if (sequence > consumed[family]) {
                    batch.put(transport.toByte())
                    batch.put((if (method == "split") 1 else 2).toByte())
                    batch.put((if (timeout == true) 2 else 1).toByte())
                    batch.putLong(downstream)
                }
            }
            next[family] = maxOf(next[family], previous)
        }
        if (next.contentEquals(consumed)) return
        val update = if (batch.position() == 0) byteArrayOf()
            else train(expected, epoch.network, batch.array().copyOf(batch.position()))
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

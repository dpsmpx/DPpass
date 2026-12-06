package com.dpsmpx.dppass.connection

/** Per-session deterministic pacing. Keep the four-packet capacity; adapt
 * only the first local receive wait. Full queues are drained promptly,
 * while an idle session makes fewer empty remote requests.
 */
internal class PersonalVpnRelayPollPace {
    private var empty = 0
    private var backlog = false

    val waitMillis: Int get() = when {
        backlog -> 1
        empty >= 12 -> 40
        empty >= 4 -> 20
        else -> 10
    }

    fun observe(local: Int, incoming: Int) {
        require(local in 0..PersonalVpnRelayBatch.MAX_PACKETS && incoming in 0..PersonalVpnRelayBatch.MAX_PACKETS)
        backlog = local == PersonalVpnRelayBatch.MAX_PACKETS || incoming == PersonalVpnRelayBatch.MAX_PACKETS
        empty = if (local == 0 && incoming == 0) minOf(empty + 1, 12) else 0
    }
}

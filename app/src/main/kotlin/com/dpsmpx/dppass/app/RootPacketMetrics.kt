package com.dpsmpx.dppass.app

/** Строгий формат локальных счётчиков отправленных вердиктов NFQUEUE. */
internal data class RootPacketMetrics(val accepted4: Long, val accepted6: Long, val changed4: Long, val changed6: Long) {
    fun follows(previous: RootPacketMetrics): Boolean =
        accepted4 >= previous.accepted4 && accepted6 >= previous.accepted6 &&
            changed4 >= previous.changed4 && changed6 >= previous.changed6

    companion object {
        fun parse(raw: String): Map<String, RootPacketMetrics>? {
            if (raw.length > 256 || !raw.endsWith('\n')) return null
            val result = linkedMapOf<String, RootPacketMetrics>()
            for (line in raw.dropLast(1).split('\n')) {
                val fields = line.split(' ')
                if (fields.size != 6 || fields[0] !in setOf("output", "input") || fields[1] != "v1" ||
                    fields[0] in result
                ) {
                    return null
                }
                val n = fields.drop(2).map {
                    if (!it.matches(Regex("0|[1-9][0-9]{0,18}"))) return null
                    it.toLongOrNull() ?: return null
                }
                if (n[2] > n[0] || n[3] > n[1] ||
                    (fields[0] == "output" && (n[2] != 0L || n[3] != 0L))
                ) {
                    return null
                }
                result[fields[0]] = RootPacketMetrics(n[0], n[1], n[2], n[3])
            }
            return result
        }
    }
}

internal class RootPacketMetricsCursor {
    private val previous = mutableMapOf<String, RootPacketMetrics>()

    fun update(raw: String): Map<String, RootPacketMetrics> {
        val next = RootPacketMetrics.parse(raw) ?: return emptyMap()
        if (next.any { (key, value) -> previous[key]?.let { !value.follows(it) } == true }) return emptyMap()
        val changed = next.filter { (key, value) -> previous[key] != value }
        previous.putAll(next)
        return changed
    }
}

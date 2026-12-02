package com.dpsmpx.dppass.app

/** Bounded streaming parser; native output is neither logged nor trusted as content evidence. */
internal class ByeDpiQuality {
    private val line = StringBuilder()
    private var overflow = false
    private var sample: LongArray? = null
    private var at = -1L

    @Synchronized fun accept(bytes: ByteArray, count: Int, now: Long) {
        if (count !in 0..bytes.size || now < 0) return
        for (i in 0 until count) {
            val ch = bytes[i].toInt() and 255
            if (ch == 10) {
                if (!overflow) {
                    val match = FORMAT.matchEntire(line.toString())
                    if (match != null) {
                        val measured = match.groupValues[1].toLongOrNull()
                        val rtt = match.groupValues[2].toLongOrNull()
                        val variation = match.groupValues[3].toLongOrNull()
                        if (measured != null && measured > at && measured in 0..now &&
                            now - measured <= FRESH_MILLIS && rtt != null && variation != null &&
                            rtt in 1..60_000_000L && variation in 0..60_000_000L
                        ) {
                            sample = longArrayOf(rtt, variation)
                            at = measured
                        }
                    }
                }
                line.setLength(0)
                overflow = false
            } else if (!overflow) {
                if (line.length >= 96 || ch !in 32..126) {
                    overflow = true
                    line.setLength(0)
                } else {
                    line.append(ch.toChar())
                }
            }
        }
    }

    @Synchronized fun latest(now: Long): LongArray? =
        if (at < 0 || now < at || now - at > FRESH_MILLIS) null else sample?.copyOf()

    private companion object {
        const val FRESH_MILLIS = 6_000L
        val FORMAT = Regex("DPPASS_TCP_INFO_V2 ([0-9]{1,16}) ([0-9]{1,8}) ([0-9]{1,8})")
    }
}

package com.dpsmpx.dppass.engine

/** Verified HTTPS result, not a ping RTT or a raw socket failure.
 * Includes TLS stream bytes in both directions, excludes tunnel framing. */
data class ServiceEndpointMeasurement(val elapsedMillis: Long, val streamBytes: Int)

/** Narrow capability: only a live backend can attest the actual route.
 * No DNS-derived destination, direct fallback or server selection here. */
interface ServiceProbeEngineSession {
    fun serviceProbeAvailable(): Boolean

    suspend fun measureServiceEndpoint(host: String, maxBytes: Int, timeoutMillis: Long): ServiceEndpointMeasurement?

    companion object {
        const val MAX_BYTES = 16 * 1024
        const val MAX_TIME_MILLIS = 10_000L
    }
}

package com.dpsmpx.dppass.engine

import com.dpsmpx.dppass.core.ProfileId

/** Verified HTTPS result, not a ping RTT or a raw socket failure.
 * Includes TLS stream bytes in both directions, excludes tunnel framing. */
data class ServiceEndpointMeasurement(val elapsedMillis: Long, val streamBytes: Int)

/** Narrow capability: only a live backend can attest the actual route.
 * No DNS-derived destination, direct fallback or server selection here. */
interface ServiceProbeEngineSession {
    fun serviceProbeAvailable(): Boolean

    suspend fun measureServiceEndpoint(host: String, maxBytes: Int, timeoutMillis: Long): ServiceEndpointMeasurement?

    /** Optional compiled alternative, never a request to start another core. */
    fun serviceCandidates(): List<CompiledServiceCandidate> = emptyList()

    suspend fun measureServiceCandidate(candidate: ProfileId, host: String, maxBytes: Int, timeoutMillis: Long): ServiceEndpointMeasurement? = null

    companion object {
        const val MAX_BYTES = 16 * 1024
        const val MAX_TIME_MILLIS = 10_000L
    }
}

/** Temporary exact-domain adaptation, independent of probe availability.
 * No general routing edit and no migration of existing flows. */
interface ServiceRouteEngineSession {
    fun setServiceRoute(host: String, candidate: ProfileId, ttlMillis: Long): Boolean
    fun removeServiceRoute(host: String): Boolean
    fun clearServiceRoutes(): Boolean

    companion object {
        const val MAX_LEASE_MILLIS = 300_000L
    }
}

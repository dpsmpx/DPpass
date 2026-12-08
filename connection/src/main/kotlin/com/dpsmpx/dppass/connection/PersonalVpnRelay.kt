package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.Secret
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * D-190: bounded, volatile, pair-scoped opaque datagram relay core.
 * Only a trusted local administrator may provision or revoke a pair.
 * No arbitrary destination, socket, network listener or WireGuard private
 * key is accepted. Authentication here is admission, not a WG handshake.
 * Each role attaches once; retirement destroys both roles and all queues.
 */
class PersonalVpnRelay(private val clock: Clock = Clock.MONOTONIC) : AutoCloseable {
    enum class Role { CLIENT, SERVER }
    class PairHandle internal constructor()
    class Channel internal constructor(internal val pair: PairHandle, internal val role: Role)
    class Provision internal constructor(
        val pair: PairHandle,
        val clientCapability: Secret,
        val serverCapability: Secret,
        val clientRecovery: Secret? = null,
        val serverRecovery: Secret? = null,
        val lifetimeMillis: Long = PAIR_TTL_MS,
    )

    private class Packet(val at: Long, val wire: ByteArray)

    private class Side(var digest: ByteArray, val recovery: ByteArray? = null, var issued: Long) {
        var renewals = 0
        var lastRenewal: Long? = null
        var channel: Channel? = null
        var lastProbe: Long? = null
        val queue = ArrayDeque<Packet>()
        var window: Long? = null
        var packets = 0

        fun allow(now: Long): Boolean {
            val start = window
            if (start != null && now - start < 0L) return false
            if (start == null || now - start >= WINDOW_MS) {
                window = now
                packets = 0
            }
            if (packets >= MAX_OPERATIONS_PER_WINDOW) return false
            packets++
            return true
        }

        fun expire(now: Long) {
            queue.removeAll { now - it.at !in 0L until DATAGRAM_TTL_MS }
        }

        fun clear() {
            digest.fill(0)
            recovery?.fill(0)
            queue.clear()
            channel = null
        }
    }

    private class PairState(
        val serverKey: String,
        val clientKey: String,
        val created: Long,
        val lifetime: Long,
        val client: Side,
        val server: Side,
    ) {
        fun side(role: Role) = if (role == Role.CLIENT) client else server
        fun other(role: Role) = if (role == Role.CLIENT) server else client
        fun clear() {
            client.clear()
            server.clear()
        }
    }

    private val random = SecureRandom()
    private val pairs = LinkedHashMap<PairHandle, PairState>()
    private var closed = false

    @Synchronized fun provision(
        serverKey: String, clientKey: String, recoverable: Boolean = false,
        lifetimeMillis: Long = PAIR_TTL_MS,
    ): Provision? {
        val now = clock.nowMillis()
        expire(now)
        if (closed || lifetimeMillis !in PAIR_TTL_MS..MAX_PAIR_TTL_MS || pairs.size >= MAX_PAIRS || serverKey == clientKey ||
            WireGuardKeys.canonical(serverKey) != serverKey || WireGuardKeys.canonical(clientKey) != clientKey ||
            pairs.values.any { it.serverKey == serverKey && it.clientKey == clientKey }
        ) {
            return null
        }
        val issued = ArrayList<Pair<Secret, ByteArray>>()
        repeat(if (recoverable) 4 else 2) {
            val next = uniqueCapability(issued.map { it.second })
            if (next == null) {
                issued.forEach { it.second.fill(0) }
                return null
            }
            issued.add(next)
        }
        val handle = PairHandle()
        pairs[handle] = PairState(
            serverKey, clientKey, now, lifetimeMillis,
            Side(issued[0].second, issued.getOrNull(2)?.second, now),
            Side(issued[1].second, issued.getOrNull(3)?.second, now),
        )
        return Provision(handle, issued[0].first, issued[1].first, issued.getOrNull(2)?.first, issued.getOrNull(3)?.first, lifetimeMillis)
    }

    /** Explicitly provisioned recovery credential is distinct from any
     * session capability. Rotate only its own role, preserve pair TTL and
     * rate window, discard both queues across the generation boundary.
     * Each successful issuance consumes a bounded slot, even if its reply
     * is lost. No retry or remote pair creation.
     */
    @Synchronized internal fun renew(credential: Secret): Secret? {
        val now = clock.nowMillis()
        expire(now)
        val digest = tokenDigest(credential) ?: return null
        try {
            for (pair in pairs.values) {
                for (role in Role.entries) {
                    val side = pair.side(role)
                    val recovery = side.recovery ?: continue
                    if (!MessageDigest.isEqual(recovery, digest)) continue
                    if (side.renewals >= MAX_RENEWALS ||
                        side.lastRenewal?.let { now - it < RENEW_INTERVAL_MS } == true
                    ) {
                        return null
                    }
                    val next = uniqueCapability(emptyList()) ?: return null
                    side.digest.fill(0)
                    side.digest = next.second
                    side.issued = now
                    side.channel = null
                    side.queue.clear()
                    pair.other(role).queue.clear()
                    side.renewals++
                    side.lastRenewal = now
                    return next.first
                }
            }
            return null
        } finally { digest.fill(0) }
    }

    private fun uniqueCapability(extra: List<ByteArray>): Pair<Secret, ByteArray>? {
        val secret = capability() ?: return null
        val digest = tokenDigest(secret) ?: return null
        val collision = extra.any { MessageDigest.isEqual(it, digest) } ||
            pairs.values.any { pair ->
                Role.entries.any { role ->
                    val side = pair.side(role)
                    MessageDigest.isEqual(side.digest, digest) ||
                        side.recovery?.let { MessageDigest.isEqual(it, digest) } == true
                }
            }
        if (collision) {
            digest.fill(0)
            return null
        }
        return secret to digest
    }

    @Synchronized fun attach(pair: PairHandle, role: Role, credential: Secret): Channel? {
        val now = clock.nowMillis()
        expire(now)
        val side = pairs[pair]?.side(role) ?: return null
        if (side.channel != null || !attachFresh(side, now)) return null
        val digest = tokenDigest(credential) ?: return null
        val matches = try { MessageDigest.isEqual(side.digest, digest) } finally { digest.fill(0) }
        if (!matches) return null
        return Channel(pair, role).also { side.channel = it }
    }

    /** Transport admission uses the unique role capability, never a remote
     * pair identifier. Attach is one-shot; exchange requires prior attach.
     * Revocation between admission and dispatch is checked again by live().
     */
    @Synchronized internal fun remoteChannel(credential: Secret, attach: Boolean): Channel? {
        val now = clock.nowMillis()
        expire(now)
        val digest = tokenDigest(credential) ?: return null
        try {
            for ((handle, state) in pairs) {
                for (role in Role.entries) {
                    val side = state.side(role)
                    if (!MessageDigest.isEqual(side.digest, digest)) continue
                    return if (attach) {
                        if (side.channel != null || !attachFresh(side, now)) {
                            null
                        } else {
                            Channel(handle, role).also { side.channel = it }
                        }
                    } else {
                        side.channel
                    }
                }
            }
            return null
        } finally {
            digest.fill(0)
        }
    }

    internal class ProbeStatus(val attached: Boolean, val peerAttached: Boolean)

    /** Read-only admission snapshot, separate bounded diagnostic pacing.
     * Recovery grants, expired unused tokens and revoked pairs are refused.
     * No channel is created and neither datagram queue is consumed.
     */
    @Synchronized internal fun probe(credential: Secret): ProbeStatus? {
        val now = clock.nowMillis()
        expire(now)
        val digest = tokenDigest(credential) ?: return null
        try {
            for (pair in pairs.values) {
                for (role in Role.entries) {
                    val side = pair.side(role)
                    if (!MessageDigest.isEqual(side.digest, digest)) continue
                    if (side.channel == null && !attachFresh(side, now)) return null
                    if (side.lastProbe?.let { now - it < PROBE_INTERVAL_MS } == true) return null
                    side.lastProbe = now
                    return ProbeStatus(side.channel != null, pair.other(role).channel != null)
                }
            }
            return null
        } finally { digest.fill(0) }
    }

    /** Copies exactly one datagram. Full queue rejects newest; no retry or blocking. */
    @Synchronized fun send(channel: Channel, wire: ByteArray): Boolean {
        val now = clock.nowMillis()
        expire(now)
        val pair = live(channel) ?: return false
        val side = pair.side(channel.role)
        val destination = pair.other(channel.role)
        if (!side.allow(now) || destination.channel == null ||
            wire.size !in MIN_DATAGRAM_BYTES..MAX_DATAGRAM_BYTES || destination.queue.size >= MAX_QUEUE
        ) {
            return false
        }
        destination.queue.addLast(Packet(now, wire.copyOf()))
        return true
    }

    /** At-most-once receive; no datagram is retained after successful removal. */
    @Synchronized fun receive(channel: Channel): ByteArray? {
        val now = clock.nowMillis()
        expire(now)
        val pair = live(channel) ?: return null
        val side = pair.side(channel.role)
        if (!side.allow(now)) return null
        return side.queue.removeFirstOrNull()?.wire
    }

    internal class DuplexResult(val sent: Boolean, val incoming: ByteArray?)

    /** Two logical operations under one monitor and one transport exchange.
     * Each direction still consumes its original operation budget.
     * Rejected upload must not hide an independently available download.
     */
    @Synchronized internal fun duplex(channel: Channel, wire: ByteArray): DuplexResult {
        if (wire.size !in MIN_DATAGRAM_BYTES..MAX_DATAGRAM_BYTES) return DuplexResult(false, null)
        return DuplexResult(send(channel, wire), receive(channel))
    }

    /** Preserve FIFO, per-datagram budget and queue limits; a rejected send
     * does not stop independent receive. Empty polling costs one operation.
     */
    @Synchronized internal fun batch(channel: Channel, packets: List<ByteArray>): PersonalVpnRelayBatch.Reply {
        var accepted = 0
        packets.forEachIndexed { index, wire ->
            if (send(channel, wire)) accepted = accepted or (1 shl index)
        }
        val incoming = ArrayList<ByteArray>()
        repeat(PersonalVpnRelayBatch.MAX_PACKETS) {
            val packet = receive(channel) ?: return PersonalVpnRelayBatch.Reply(packets.size, accepted, incoming)
            incoming.add(packet)
        }
        return PersonalVpnRelayBatch.Reply(packets.size, accepted, incoming)
    }

    /** Either participant may retire its own live pair, never another pair. */
    @Synchronized fun detach(channel: Channel): Boolean {
        expire(clock.nowMillis())
        if (live(channel) == null) return false
        return retire(channel.pair)
    }

    /** Unused capabilities expire independently of the active pair.
     * Attached roles remain valid until pair expiry or explicit retirement.
     */
    private fun attachFresh(side: Side, now: Long): Boolean =
        now - side.issued in 0L until ATTACH_TTL_MS

    enum class Admission { WAITING, ATTACHED, EXPIRED }
    data class PairStatus(
        val remainingMillis: Long, val client: Admission, val server: Admission,
        val clientRenewals: Int, val serverRenewals: Int,
    )

    /** Local operator view: no capabilities, public keys, packet content or addresses. */
    @Synchronized fun status(handle: PairHandle): PairStatus? {
        val now = clock.nowMillis()
        expire(now)
        val pair = pairs[handle] ?: return null
        fun admission(side: Side) = when {
            side.channel != null -> Admission.ATTACHED
            attachFresh(side, now) -> Admission.WAITING
            else -> Admission.EXPIRED
        }
        return PairStatus(
            pair.lifetime - (now - pair.created), admission(pair.client), admission(pair.server),
            pair.client.renewals, pair.server.renewals,
        )
    }

    /** Local operator membership check; also retires expired entries. */
    @Synchronized fun contains(pair: PairHandle): Boolean {
        expire(clock.nowMillis())
        return pairs.containsKey(pair)
    }

    /** Trusted local administration only, not a remote operation. */
    @Synchronized fun revoke(pair: PairHandle): Boolean {
        expire(clock.nowMillis())
        return retire(pair)
    }

    @Synchronized override fun close() {
        closed = true
        pairs.values.forEach { it.clear() }
        pairs.clear()
    }

    private fun live(channel: Channel): PairState? =
        pairs[channel.pair]?.takeIf { it.side(channel.role).channel === channel }

    private fun retire(pair: PairHandle): Boolean {
        val removed = pairs.remove(pair) ?: return false
        removed.clear()
        return true
    }

    private fun expire(now: Long) {
        val iterator = pairs.entries.iterator()
        while (iterator.hasNext()) {
            val state = iterator.next().value
            if (now - state.created !in 0L until state.lifetime) {
                state.clear()
                iterator.remove()
            } else {
                state.client.expire(now)
                state.server.expire(now)
            }
        }
    }

    private fun capability(): Secret? {
        val raw = ByteArray(32).also(random::nextBytes)
        return try {
            if (raw.all { it == 0.toByte() }) {
                null
            } else {
                Secret(Base64.getUrlEncoder().withoutPadding().encodeToString(raw))
            }
        } finally { raw.fill(0) }
    }

    companion object {
        const val MAX_PAIRS = 16
        const val MAX_QUEUE = 32
        const val MIN_DATAGRAM_BYTES = 32
        const val MAX_DATAGRAM_BYTES = 2048
        const val MAX_OPERATIONS_PER_WINDOW = 256
        const val WINDOW_MS = 1_000L
        const val DATAGRAM_TTL_MS = 5_000L
        const val PAIR_TTL_MS = 600_000L
        const val MAX_PAIR_TTL_MS = 28_800_000L
        const val ATTACH_TTL_MS = 600_000L
        const val MAX_RENEWALS = 3
        const val RENEW_INTERVAL_MS = 5_000L
        const val PROBE_INTERVAL_MS = 1_000L
    }
}

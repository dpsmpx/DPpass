package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * D-176/D-179: bounded, locally administered broker core.
 * Optional encrypted registry; queues and budgets remain volatile.
 * No HTTP listener, registration over the network, or default
 * operator. The caller must not expose register() as a remote operation.
 * All wire data are untrusted; only the paired server can authenticate them.
 */
class PersonalVpnRendezvousBroker private constructor(
    private val clock: Clock,
    private val store: EncryptingBlobStore?,
) {
    constructor(clock: Clock = Clock.MONOTONIC) : this(clock, null)
    class Ticket internal constructor(internal val handle: String)
    class Delivery internal constructor(internal val handle: String, private val bytes: ByteArray) {
        fun wire(): ByteArray = bytes.copyOf()
    }

    private class Budget {
        private var start: Long? = null
        private var used = 0

        fun take(now: Long, limit: Int): Boolean {
            val previous = start
            if (previous != null && now - previous < 0L) return false
            if (previous == null || now - previous >= WINDOW_MS) {
                start = now
                used = 0
            }
            if (used >= limit) return false
            used++
            return true
        }
    }

    private class Grant(val digest: ByteArray, val budget: Budget = Budget())
    private class Owner(val digest: ByteArray) {
        val grants = LinkedHashMap<String, Grant>()
        val polls = Budget()
    }
    private class Pending(
        val server: String,
        val client: String,
        val created: Long,
        val mailboxTicket: PersonalVpnRendezvousMailbox.Ticket,
        var mailboxDelivery: PersonalVpnRendezvousMailbox.Delivery? = null,
        var delivery: Delivery? = null,
    )

    private val random = SecureRandom()
    private val mailbox = PersonalVpnRendezvousMailbox(clock)
    private val owners = LinkedHashMap<String, Owner>()
    private val pending = LinkedHashMap<Ticket, Pending>()
    private var storageFailed = false
    private var closed = false

    /** Trusted local administrator only. Returns capability once, never replaces an owner. */
    @Synchronized fun register(server: String): Secret? {
        if (closed || storageFailed || WireGuardKeys.canonical(server) != server || owners.containsKey(server) || owners.size >= MAX_OWNERS) return null
        val secret = generate() ?: return null
        owners[server] = Owner(tokenDigest(secret) ?: return null)
        return if (commitRegistry()) secret else null
    }

    /** Explicit owner action; never auto-enrol from a wire lookup hint. */
    @Synchronized fun issue(server: String, credential: Secret, client: String): Secret? {
        val owner = owner(server, credential) ?: return null
        if (WireGuardKeys.canonical(client) != client || client == server ||
            owner.grants.containsKey(client) || owner.grants.size >= MAX_CLIENTS
        ) {
            return null
        }
        val secret = generate() ?: return null
        owner.grants[client] = Grant(tokenDigest(secret) ?: return null)
        return if (commitRegistry()) secret else null
    }

    @Synchronized fun revoke(server: String, credential: Secret, client: String): Boolean {
        val owner = owner(server, credential) ?: return false
        val removed = owner.grants.remove(client) ?: return false
        removed.digest.fill(0)
        discard { it.server == server && it.client == client }
        return commitRegistry()
    }

    @Synchronized fun removeOwner(server: String, credential: Secret): Boolean {
        if (owner(server, credential) == null) return false
        val removed = owners.remove(server) ?: return false
        removed.digest.fill(0)
        removed.grants.values.forEach { it.digest.fill(0) }
        discard { it.server == server }
        return commitRegistry()
    }

    /** One outstanding exchange per grant; authenticated submissions consume its budget. */
    @Synchronized fun submit(credential: Secret, wire: ByteArray): Ticket? {
        expire()
        if (wire.size != PersonalVpnRendezvous.REQUEST_BYTES) return null
        val snapshot = wire.copyOf()
        val client = PersonalVpnRendezvous.requestedClient(snapshot) ?: return null
        val server = Base64.getEncoder().encodeToString(snapshot.copyOfRange(1, 33))
        val grant = grant(server, client, credential) ?: return null
        val now = clock.nowMillis()
        if (!grant.budget.take(now, MAX_SUBMISSIONS) ||
            pending.size >= MAX_PENDING || pending.values.any { it.server == server && it.client == client }
        ) {
            return null
        }
        val ticket = mailbox.submit(snapshot) ?: return null
        return Ticket(ticket.id).also { pending[it] = Pending(server, client, now, ticket) }
    }

    @Synchronized fun poll(server: String, credential: Secret): Delivery? {
        expire()
        val owner = owner(server, credential) ?: return null
        if (!owner.polls.take(clock.nowMillis(), MAX_POLLS)) return null
        val item = mailbox.next(server) ?: return null
        val entry = pending.values.singleOrNull { it.mailboxTicket.id == item.id && it.server == server } ?: return null
        val delivery = Delivery(item.reply, item.wire.copyOf())
        entry.mailboxDelivery = item
        entry.delivery = delivery
        return delivery
    }

    @Synchronized fun respond(server: String, credential: Secret, delivery: Delivery, wire: ByteArray): Boolean {
        expire()
        if (owner(server, credential) == null || wire.size !in 30..PersonalVpnRendezvous.MAX_RESPONSE) return false
        val entry = pending.values.singleOrNull { it.server == server && it.delivery === delivery } ?: return false
        val underlying = entry.mailboxDelivery ?: return false
        return mailbox.respond(underlying, wire)
    }

    @Synchronized fun receive(credential: Secret, ticket: Ticket): ByteArray? {
        expire()
        val entry = pending[ticket] ?: return null
        if (grant(entry.server, entry.client, credential) == null) return null
        val response = mailbox.receive(entry.mailboxTicket) ?: return null
        pending.remove(ticket)
        return response
    }

    @Synchronized fun cancel(credential: Secret, ticket: Ticket): Boolean {
        expire()
        val entry = pending[ticket] ?: return false
        if (grant(entry.server, entry.client, credential) == null) return false
        mailbox.cancel(entry.mailboxTicket)
        pending.remove(ticket)
        return true
    }

    // D-177: opaque wire handles resolve only against live bounded entries.
    // The existing methods still verify credentials and consume handles atomically.
    @Synchronized internal fun receiveByHandle(credential: Secret, handle: String): ByteArray? {
        expire()
        val ticket = pending.keys.singleOrNull { it.handle == handle } ?: return null
        return receive(credential, ticket)
    }

    @Synchronized internal fun cancelByHandle(credential: Secret, handle: String): Boolean {
        expire()
        val ticket = pending.keys.singleOrNull { it.handle == handle } ?: return false
        return cancel(credential, ticket)
    }

    @Synchronized internal fun respondByHandle(
        server: String, credential: Secret, handle: String, wire: ByteArray,
    ): Boolean {
        expire()
        val delivery = pending.values.singleOrNull { it.server == server && it.delivery?.handle == handle }?.delivery
            ?: return false
        return respond(server, credential, delivery, wire)
    }

    /**
     * All mutations and storage writes happen under the same broker monitor.
     * On write refusal the entire instance becomes unavailable: even an old
     * credential must not remain usable after an unconfirmed revocation.
     * The operator must resolve the storage fault before reopening.
     */
    private fun commitRegistry(): Boolean {
        val target = store ?: return true
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { data ->
            data.writeInt(REGISTRY_MAGIC)
            data.writeByte(owners.size)
            for ((server, owner) in owners) {
                data.write(Base64.getDecoder().decode(server))
                data.write(owner.digest)
                data.writeByte(owner.grants.size)
                for ((client, grant) in owner.grants) {
                    data.write(Base64.getDecoder().decode(client))
                    data.write(grant.digest)
                }
            }
        }
        val raw = out.toByteArray()
        val saved = try { target.write(REGISTRY_KEY, raw) } finally { raw.fill(0) }
        if (saved.isSuccess) return true
        storageFailed = true
        discard { true }
        clearOwners()
        return false
    }

    private fun restoreRegistry(raw: ByteArray): Boolean {
        if (raw.size !in 5..MAX_REGISTRY_BYTES) return false
        return try {
            DataInputStream(ByteArrayInputStream(raw)).use { data ->
                if (data.readInt() != REGISTRY_MAGIC) return false
                val count = data.readUnsignedByte()
                if (count > MAX_OWNERS) return false
                val digests = HashSet<String>()
                fun bytes() = ByteArray(32).also(data::readFully)
                fun key(): String {
                    val value = Base64.getEncoder().encodeToString(bytes())
                    require(WireGuardKeys.canonical(value) == value)
                    return value
                }
                fun digest(): ByteArray {
                    val value = bytes()
                    require(digests.add(Base64.getEncoder().encodeToString(value)))
                    return value
                }
                repeat(count) {
                    val server = key()
                    require(!owners.containsKey(server))
                    val owner = Owner(digest())
                    val grants = data.readUnsignedByte()
                    require(grants <= MAX_CLIENTS)
                    repeat(grants) {
                        val client = key()
                        require(client != server && !owner.grants.containsKey(client))
                        owner.grants[client] = Grant(digest())
                    }
                    owners[server] = owner
                }
                data.read() == -1
            }
        } catch (_: Exception) {
            false
        }
    }

    /** Stop before releasing the process lease. Stale API/session references
     * cannot mutate the registry or deliver pending envelopes after shutdown. */
    @Synchronized internal fun stop() {
        if (closed) return
        closed = true
        discard { true }
        clearOwners()
    }

    private fun clearOwners() {
        for (owner in owners.values) {
            owner.digest.fill(0)
            for (grant in owner.grants.values) grant.digest.fill(0)
        }
        owners.clear()
    }

    private fun owner(server: String, credential: Secret): Owner? =
        owners[server]?.takeIf { matches(it.digest, credential) }

    private fun grant(server: String, client: String, credential: Secret): Grant? =
        owners[server]?.grants?.get(client)?.takeIf { matches(it.digest, credential) }

    private fun matches(expected: ByteArray, credential: Secret): Boolean =
        tokenDigest(credential)?.let { MessageDigest.isEqual(expected, it) } ?: false

    private fun generate(): Secret? {
        val raw = ByteArray(32).also(random::nextBytes)
        return try {
            val candidate = Secret(Base64.getUrlEncoder().withoutPadding().encodeToString(raw))
            val digest = tokenDigest(candidate) ?: return null
            if (owners.values.any { owner ->
                    MessageDigest.isEqual(owner.digest, digest) ||
                        owner.grants.values.any { MessageDigest.isEqual(it.digest, digest) }
                }
            ) {
                null
            } else {
                candidate
            }
        } finally { raw.fill(0) }
    }

    private fun expire() {
        val now = clock.nowMillis()
        discard { now - it.created !in 0L until PersonalVpnRendezvous.LIFETIME_MS }
    }

    private fun discard(predicate: (Pending) -> Boolean) {
        val it = pending.entries.iterator()
        while (it.hasNext()) {
            val entry = it.next().value
            if (predicate(entry)) {
                mailbox.cancel(entry.mailboxTicket)
                it.remove()
            }
        }
    }

    companion object {
        const val REGISTRY_KEY = "broker/personal-vpn-registry"
        private const val REGISTRY_MAGIC = 0x44505231
        private const val MAX_REGISTRY_BYTES = 5 + 16 * (65 + 16 * 64)

        /**
         * Open under an exclusive operator-owned storage lease. Missing
         * record is a fresh registry; malformed/unreadable never falls back
         * to empty. No process lock or rollback protection is implied.
         */
        internal fun open(store: EncryptingBlobStore, clock: Clock = Clock.MONOTONIC): Outcome<PersonalVpnRendezvousBroker> {
            val broker = PersonalVpnRendezvousBroker(clock, store)
            val raw = when (val read = store.read(REGISTRY_KEY)) {
                is Outcome.Failure -> return read
                is Outcome.Success -> read.value ?: return Outcome.Success(broker)
            }
            return try {
                if (broker.restoreRegistry(raw)) {
                    Outcome.Success(broker)
                } else {
                    broker.stop()
                    Outcome.failure(DiagCode.STORAGE_CORRUPTED, "реестр rendezvous повреждён")
                }
            } finally { raw.fill(0) }
        }

        const val MAX_OWNERS = 16
        const val MAX_CLIENTS = 16
        const val MAX_PENDING = 64
        const val MAX_SUBMISSIONS = 4
        const val MAX_POLLS = 64
        const val WINDOW_MS = 30_000L
    }
}

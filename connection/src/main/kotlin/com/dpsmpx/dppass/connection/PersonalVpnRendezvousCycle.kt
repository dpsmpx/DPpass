package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.runInterruptible

/**
 * D-182: one explicitly requested, caller-scoped broker exchange.
 * Bounded attempts; no retry of submit, automatic background task,
 * default broker, or activation of WireGuard. A failure leaves the pair
 * unchanged. Cancellation does not start additional network requests;
 * an outstanding receipt is then abandoned to the broker TTL.
 */
class PersonalVpnRendezvousCycle(
    private val pairs: PersonalVpnClientPairStore,
    private val clock: Clock = Clock.MONOTONIC,
    private val pause: suspend (Long) -> Unit = { delay(it) },
) {
    suspend fun refresh(session: PersonalVpnRendezvousBrokerSession): Outcome<PersonalVpnClientPairStore.Pairing> =
        refreshGuarded(session, { true }, pairs::refresh)

    internal suspend fun refreshGuarded(
        session: PersonalVpnRendezvousBrokerSession,
        current: () -> Boolean,
        commit: (PersonalVpnClientPairStore.Snapshot, PersonalVpnRendezvous.VerifiedAssignment) -> Outcome<PersonalVpnClientPairStore.Pairing>,
    ): Outcome<PersonalVpnClientPairStore.Pairing> {
        val context = currentCoroutineContext()
        context.ensureActive()
        // Pin both the pair and the budget before invoking the first external callback.
        val generation = pairs.generationToken()
        val started = clock.nowMillis()
        val initiallyOwned = current()
        context.ensureActive()
        val first = clock.nowMillis()
        if (!initiallyOwned || first < started || first - started !in 0L until BUDGET_MS) return refused()
        if (pairs.generationToken() !== generation) return refused()
        val snapshot = when (val loaded = pairs.snapshot()) {
            is Outcome.Failure -> return loaded
            is Outcome.Success -> loaded.value ?: return refused()
        }
        if (snapshot.generation !== generation) return refused()
        val pair = snapshot.pair
        var last = first
        var retired = false

        // Проверка внутри IO dispatch исключает запуск операции после смены владельца
        // или истечения бюджета, пока coroutine ожидала свободный IO поток.
        fun admitted(): Boolean {
            context.ensureActive()
            if (retired) return false
            if (pairs.generationToken() !== snapshot.generation) {
                retired = true
                return false
            }
            val owned = current()
            context.ensureActive()
            val now = clock.nowMillis()
            if (!owned || pairs.generationToken() !== snapshot.generation || now < last || now - started !in 0L until BUDGET_MS) {
                retired = true
                return false
            }
            last = now
            return true
        }
        val challenge = when (
            val begun = PersonalVpnRendezvous.begin(
                pair.identity, pair.assignment, pair.assignment.serverId, clock,
            )
        ) {
            is Outcome.Failure -> return begun
            is Outcome.Success -> begun.value
        }
        if (!admitted()) return refused()
        val receipt = runInterruptible(Dispatchers.IO) {
            if (admitted()) session.submit(challenge.wire()) else null
        } ?: return refused()
        var received = false
        var cancelled = false
        try {
            repeat(MAX_RECEIVES) { index ->
                if (!admitted()) return refused()
                if (index != 0) pause(POLL_INTERVAL_MS)
                if (!admitted()) return refused()
                val response = runInterruptible(Dispatchers.IO) {
                    if (admitted()) session.receiveResult(receipt) else null
                } ?: return refused()
                if (!admitted()) return refused()
                when (response) {
                    PersonalVpnRendezvousBrokerSession.ReceiveResult.Pending -> Unit
                    PersonalVpnRendezvousBrokerSession.ReceiveResult.Refused -> return refused()
                    is PersonalVpnRendezvousBrokerSession.ReceiveResult.Received -> {
                        received = true
                        val verified = when (val result = challenge.complete(response.wire())) {
                            is Outcome.Failure -> return result
                            is Outcome.Success -> result.value
                        }
                        if (!admitted()) return refused()
                        return commit(snapshot, verified)
                    }
                }
            }
            return refused()
        } catch (e: CancellationException) {
            cancelled = true
            throw e
        } finally {
            // No cleanup I/O after cancellation or budget expiry. Broker TTL
            // also covers a lost submit response or failed cancel.
            if (!received && !cancelled && admitted()) {
                runInterruptible(Dispatchers.IO) {
                    if (admitted()) session.cancel(receipt)
                }
            }
        }
    }

    companion object {
        const val MAX_RECEIVES = 5
        const val POLL_INTERVAL_MS = 1_000L
        const val BUDGET_MS = 25_000L

        private fun refused() = Outcome.failure(DiagCode.PAIRING_REFUSED, "цикл rendezvous не подтверждён")
    }
}

/**
 * One explicitly scheduled owner step. The trusted network generation
 * supplies endpoint, port and DNS; the broker cannot choose them.
 * The live management roster and request MAC are checked again.
 */
class PersonalVpnRendezvousOwnerStep(private val management: PersonalVpnManagement) {
    enum class Result { NO_REQUEST, ANSWERED, REFUSED, TRANSPORT_FAILED, STALE }

    fun step(
        session: PersonalVpnRendezvousBrokerSession,
        endpoint: String,
        port: Int,
        dnsIpv4: String,
        current: () -> Boolean = { true },
    ): Result {
        val generation = management.rendezvousGeneration()
        fun refusal(): Result? = when {
            !current() -> Result.STALE
            management.rendezvousGeneration() !== generation -> Result.REFUSED
            else -> null
        }
        refusal()?.let { return it }
        if (port !in 1024..65535 ||
            !(PersonalVpnProtectedEgressCompiler.isPublicIpv4(endpoint) || PersonalVpnProtectedEgressCompiler.isLanIpv4(endpoint)) ||
            !PersonalVpnProtectedEgressCompiler.isPublicIpv4(dnsIpv4)
        ) {
            return Result.REFUSED
        }
        val roster = management.inspect().valueOrNull() ?: return Result.REFUSED
        refusal()?.let { return it }
        val polled = session.pollResult(roster.serverPublicKey)
        refusal()?.let { return it }
        val delivery = when (polled) {
            PersonalVpnRendezvousBrokerSession.PollResult.Empty -> return Result.NO_REQUEST
            PersonalVpnRendezvousBrokerSession.PollResult.Refused -> return Result.TRANSPORT_FAILED
            is PersonalVpnRendezvousBrokerSession.PollResult.Delivered -> polled.request
        }
        val reply = management.answerRendezvous(delivery.wire(), endpoint, port, dnsIpv4).valueOrNull()
            ?: return Result.REFUSED
        refusal()?.let { return it }
        val sent = session.respond(roster.serverPublicKey, delivery, reply)
        refusal()?.let { return it }
        return if (sent) Result.ANSWERED else Result.TRANSPORT_FAILED
    }
}

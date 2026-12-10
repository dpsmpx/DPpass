package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRendezvousOwnerLoopTest {
    @Test fun boundedSequentialBackoffAndRecovery() = runBlocking {
        val failed = PersonalVpnRendezvousOwnerStep.Result.TRANSPORT_FAILED
        val results = listOf(
            failed, failed, failed, failed, failed,
            PersonalVpnRendezvousOwnerStep.Result.NO_REQUEST, PersonalVpnRendezvousOwnerStep.Result.REFUSED,
            PersonalVpnRendezvousOwnerStep.Result.ANSWERED,
        )
        val waits = mutableListOf<Long>()
        val reports = mutableListOf<PersonalVpnRendezvousOwnerStep.Result>()
        var index = 0
        PersonalVpnRendezvousOwnerLoop { waits += it }.run(
            { index < results.size }, { results[index++] }, { reports += it },
        )
        assertEquals(results.dropLast(1), reports)
        assertEquals(listOf(2_000L, 4_000L, 8_000L, 16_000L, 16_000L, 1_000L, 1_000L), waits)
    }

    @Test fun stalePollCannotRespondAndLiveOwnerCanAnswerNextChallenge() {
        val clock = ManualClock()
        val manager = PersonalVpnManagement(
            EncryptingBlobStore(
                InMemoryBlobStore(),
                KeyProvider { Outcome.Success(ByteArray(32) { 33 }) },
            ),
        )
        val roster = assertNotNull(manager.initialize().valueOrNull())
        val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        val old = PersonalVpnClientConfig.Assignment(roster.serverPublicKey, client.publicKey, 2, "192.168.1.10", 51820, "1.1.1.1")
        val broker = PersonalVpnRendezvousBroker(clock)
        val api = PersonalVpnRendezvousBrokerApi(broker)
        val owner = assertNotNull(broker.register(old.serverPublicKey))
        val grant = assertNotNull(broker.issue(old.serverPublicKey, owner, client.publicKey))
        fun session(secret: Secret) = PersonalVpnRendezvousBrokerSession { path, body -> api.post(path, secret, body) }
        fun begin() = assertNotNull(PersonalVpnRendezvous.begin(client, old, old.serverId, clock).valueOrNull())
        val clientSession = session(grant)
        val receipt = assertNotNull(clientSession.submit(begin().wire()))
        var active = true
        var responds = 0
        val stale = PersonalVpnRendezvousBrokerSession { path, body ->
            val response = api.post(path, owner, body)
            if (path == "/v1/poll") active = false
            if (path == "/v1/respond") responds++
            response
        }
        val step = PersonalVpnRendezvousOwnerStep(manager)
        assertEquals(PersonalVpnRendezvousOwnerStep.Result.STALE, step.step(stale, "192.168.1.11", 51820, old.dnsIpv4) { active })
        assertEquals(0, responds)
        assertNull(clientSession.receive(receipt))
        clock.advance(30_000)
        val request = begin()
        val next = assertNotNull(clientSession.submit(request.wire()))
        assertEquals(PersonalVpnRendezvousOwnerStep.Result.ANSWERED, step.step(session(owner), "192.168.1.11", 51820, old.dnsIpv4))
        assertEquals(old.copy(endpoint = "192.168.1.11"), request.complete(assertNotNull(clientSession.receive(next))).valueOrNull()?.assignment)
    }

    @Test fun transportRefusalDiffersFromEmptyAndStaleLoopDoesNoIo() = runBlocking {
        var calls = 0
        PersonalVpnRendezvousOwnerLoop { error("unexpected wait") }.run({ false }, {
            calls++
            PersonalVpnRendezvousOwnerStep.Result.NO_REQUEST
        })
        assertEquals(0, calls)
        val rejected = PersonalVpnRendezvousBrokerSession { _, _ -> PersonalVpnRendezvousBrokerApi.Reply(0) }
        val server = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        assertEquals(PersonalVpnRendezvousBrokerSession.PollResult.Refused, rejected.pollResult(server.publicKey))
        val empty = PersonalVpnRendezvousBrokerSession { _, _ -> PersonalVpnRendezvousBrokerApi.Reply(204) }
        assertEquals(PersonalVpnRendezvousBrokerSession.PollResult.Empty, empty.pollResult(server.publicKey))
    }

    @Test
    fun staleResultDoesNotReportOrPause() = runBlocking {
        var calls = 0
        PersonalVpnRendezvousOwnerLoop { error("unexpected wait") }.run(
            { true },
            { calls++; PersonalVpnRendezvousOwnerStep.Result.STALE },
            { error("stale report") },
        )
        assertEquals(1, calls)
    }

    @Test
    fun ownershipLossDuringStepDiscardsResult() = runBlocking {
        var active = true
        var calls = 0
        PersonalVpnRendezvousOwnerLoop { error("unexpected wait") }.run(
            { active },
            { calls++; active = false; PersonalVpnRendezvousOwnerStep.Result.ANSWERED },
            { error("stale report") },
        )
        assertEquals(1, calls)
    }

    @Test
    fun ownershipLossDuringReportDoesNotWaitBackoff() = runBlocking {
        var active = true
        var reports = 0
        PersonalVpnRendezvousOwnerLoop { error("unexpected wait") }.run(
            { active },
            { PersonalVpnRendezvousOwnerStep.Result.TRANSPORT_FAILED },
            { reports++; active = false },
        )
        assertEquals(1, reports)
    }

    @Test
    fun ownershipLossDuringPausePreventsAnotherStep() = runBlocking {
        var active = true
        var calls = 0
        val waits = mutableListOf<Long>()
        PersonalVpnRendezvousOwnerLoop { waits += it; active = false }.run(
            { active },
            { calls++; PersonalVpnRendezvousOwnerStep.Result.NO_REQUEST },
        )
        assertEquals(1, calls)
        assertEquals(listOf(1_000L), waits)
    }

    @Test
    fun cancellationDuringReportPreventsBackoff(): Unit = runBlocking {
        val job = Job(currentCoroutineContext()[Job])
        try {
            assertFailsWith<CancellationException> {
                withContext(job) {
                    PersonalVpnRendezvousOwnerLoop { error("unexpected wait") }.run(
                        { true },
                        { PersonalVpnRendezvousOwnerStep.Result.TRANSPORT_FAILED },
                        { job.cancel() },
                    )
                }
            }
        } finally {
            job.cancel()
        }
    }

    @Test
    fun cancellationDuringOwnershipCheckPreventsIo(): Unit = runBlocking {
        val job = Job(currentCoroutineContext()[Job])
        try {
            assertFailsWith<CancellationException> {
                withContext(job) {
                    PersonalVpnRendezvousOwnerLoop { error("unexpected wait") }.run(
                        { job.cancel(); true },
                        { error("unexpected I/O") },
                    )
                }
            }
        } finally {
            job.cancel()
        }
    }

    @Test
    fun failureBackoffResetsAfterNonTransportResult() = runBlocking {
        val failed = PersonalVpnRendezvousOwnerStep.Result.TRANSPORT_FAILED
        val results = listOf(failed, failed, PersonalVpnRendezvousOwnerStep.Result.REFUSED, failed)
        val waits = mutableListOf<Long>()
        var index = 0
        var active = true
        PersonalVpnRendezvousOwnerLoop {
            waits += it
            active = index < results.size
        }.run({ active }, { results[index++] })
        assertEquals(listOf(2_000L, 4_000L, 1_000L, 2_000L), waits)
        assertEquals(results.size, index)
    }
}

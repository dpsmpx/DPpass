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

    private class OwnerFixture {
        val clock = ManualClock()
        val manager = PersonalVpnManagement(
            EncryptingBlobStore(InMemoryBlobStore(), KeyProvider { Outcome.Success(ByteArray(32) { 34 }) }),
        )
        val roster = assertNotNull(manager.initialize().valueOrNull())
        val client = assertNotNull(PersonalVpnIdentity.generate().valueOrNull())
        val assignment = PersonalVpnClientConfig.Assignment(
            roster.serverPublicKey, client.publicKey, 2, "192.168.1.10", 51820, "1.1.1.1",
        )
        val broker = PersonalVpnRendezvousBroker(clock)
        val api = PersonalVpnRendezvousBrokerApi(broker)
        val owner = assertNotNull(broker.register(roster.serverPublicKey))
        val grant = assertNotNull(broker.issue(roster.serverPublicKey, owner, client.publicKey))
        val step = PersonalVpnRendezvousOwnerStep(manager)

        init {
            assertTrue(manager.approveLocal(client.publicKey).isSuccess)
        }

        fun request(): PersonalVpnRendezvousBrokerSession =
            PersonalVpnRendezvousBrokerSession { path, body -> api.post(path, grant, body) }.also {
                val challenge = assertNotNull(
                    PersonalVpnRendezvous.begin(client, assignment, assignment.serverId, clock).valueOrNull(),
                )
                assertNotNull(it.submit(challenge.wire()))
            }

        fun ownerSession(after: (String) -> Unit = {}): PersonalVpnRendezvousBrokerSession =
            PersonalVpnRendezvousBrokerSession { path, body ->
                api.post(path, owner, body).also { after(path) }
            }
    }

    @Test
    fun invalidEndpointDnsAndPortNeverPoll() {
        val fixture = OwnerFixture()
        val noIo = PersonalVpnRendezvousBrokerSession { _, _ -> error("invalid configuration must not poll") }
        val invalidEndpoints = listOf(
            "", "example.org", "::1", "127.0.0.1", "0.0.0.0", "224.0.0.1",
            "100.64.0.1", "169.254.1.1", "10.214.128.2",
        )
        for (endpoint in invalidEndpoints) {
            assertEquals(
                PersonalVpnRendezvousOwnerStep.Result.REFUSED,
                fixture.step.step(noIo, endpoint, 51820, "1.1.1.1"),
            )
        }
        for (dns in listOf("", "192.168.1.1", "8.8.8.999", "::1")) {
            assertEquals(
                PersonalVpnRendezvousOwnerStep.Result.REFUSED,
                fixture.step.step(noIo, "192.168.1.10", 51820, dns),
            )
        }
        for (port in listOf(0, 1023, 65536)) {
            assertEquals(
                PersonalVpnRendezvousOwnerStep.Result.REFUSED,
                fixture.step.step(noIo, "192.168.1.10", port, "1.1.1.1"),
            )
        }
        assertEquals(
            PersonalVpnRendezvousOwnerStep.Result.NO_REQUEST,
            fixture.step.step(fixture.ownerSession(), "192.168.1.10", 51820, "1.1.1.1"),
        )
    }

    @Test
    fun revokeAndReapproveDuringPollCannotRespondToOldDelivery() {
        val fixture = OwnerFixture()
        fixture.request()
        val calls = mutableListOf<String>()
        val session = fixture.ownerSession { path ->
            calls += path
            if (path == "/v1/poll") {
                assertTrue(fixture.manager.revoke(fixture.client.publicKey).isSuccess)
                assertTrue(fixture.manager.approveLocal(fixture.client.publicKey).isSuccess)
            }
        }
        assertEquals(
            PersonalVpnRendezvousOwnerStep.Result.REFUSED,
            fixture.step.step(session, "192.168.1.11", 51820, "1.1.1.1"),
        )
        assertEquals(listOf("/v1/poll"), calls)
    }

    @Test
    fun rosterChangeAfterAnswerPreparationSuppressesRespond() {
        val fixture = OwnerFixture()
        fixture.request()
        var checks = 0
        val calls = mutableListOf<String>()
        assertEquals(
            PersonalVpnRendezvousOwnerStep.Result.REFUSED,
            fixture.step.step(fixture.ownerSession { calls += it }, "192.168.1.11", 51820, "1.1.1.1") {
                if (++checks == 4) {
                    assertTrue(fixture.manager.revoke(fixture.client.publicKey).isSuccess)
                    assertTrue(fixture.manager.approveLocal(fixture.client.publicKey).isSuccess)
                }
                true
            },
        )
        assertEquals(listOf("/v1/poll"), calls)
    }

    @Test
    fun generationChangeBeforePollLeavesRequestAvailableForNewStep() {
        val fixture = OwnerFixture()
        fixture.request()
        var checks = 0
        assertEquals(
            PersonalVpnRendezvousOwnerStep.Result.REFUSED,
            fixture.step.step(
                PersonalVpnRendezvousBrokerSession { _, _ -> error("stale poll") },
                "192.168.1.11", 51820, "1.1.1.1",
            ) {
                if (++checks == 2) assertTrue(fixture.manager.initialize().isSuccess)
                true
            },
        )
        assertEquals(
            PersonalVpnRendezvousOwnerStep.Result.ANSWERED,
            fixture.step.step(fixture.ownerSession(), "192.168.1.11", 51820, "1.1.1.1"),
        )
    }

    @Test
    fun mutationDuringRespondDoesNotPublishAnsweredStatus() {
        val fixture = OwnerFixture()
        fixture.request()
        val calls = mutableListOf<String>()
        val session = fixture.ownerSession { path ->
            calls += path
            if (path == "/v1/respond") assertTrue(fixture.manager.revoke(fixture.client.publicKey).isSuccess)
        }
        assertEquals(
            PersonalVpnRendezvousOwnerStep.Result.REFUSED,
            fixture.step.step(session, "192.168.1.11", 51820, "1.1.1.1"),
        )
        assertEquals(listOf("/v1/poll", "/v1/respond"), calls)
    }

    @Test
    fun invalidConfigurationLeavesPendingRequestForCorrectedStep() {
        val fixture = OwnerFixture()
        fixture.request()
        val calls = mutableListOf<String>()
        val session = fixture.ownerSession { calls += it }
        assertEquals(
            PersonalVpnRendezvousOwnerStep.Result.REFUSED,
            fixture.step.step(session, "10.214.128.2", 51820, "1.1.1.1"),
        )
        assertTrue(calls.isEmpty())
        assertEquals(
            PersonalVpnRendezvousOwnerStep.Result.ANSWERED,
            fixture.step.step(session, "192.168.1.11", 51820, "1.1.1.1"),
        )
        assertEquals(listOf("/v1/poll", "/v1/respond"), calls)
    }

    @Test
    fun publicAndLanEndpointsWithBoundaryPortsCanAnswer() {
        for ((endpoint, port) in listOf("8.8.8.8" to 1024, "192.168.1.11" to 65535)) {
            val fixture = OwnerFixture()
            fixture.request()
            val calls = mutableListOf<String>()
            assertEquals(
                PersonalVpnRendezvousOwnerStep.Result.ANSWERED,
                fixture.step.step(fixture.ownerSession { calls += it }, endpoint, port, "1.1.1.1"),
            )
            assertEquals(listOf("/v1/poll", "/v1/respond"), calls)
        }
    }

    @Test
    fun networkLossTakesPrecedenceOverRosterMutation() {
        val fixture = OwnerFixture()
        fixture.request()
        var active = true
        val calls = mutableListOf<String>()
        val session = fixture.ownerSession { path ->
            calls += path
            if (path == "/v1/poll") {
                assertTrue(fixture.manager.revoke(fixture.client.publicKey).isSuccess)
                active = false
            }
        }
        assertEquals(
            PersonalVpnRendezvousOwnerStep.Result.STALE,
            fixture.step.step(session, "192.168.1.11", 51820, "1.1.1.1") { active },
        )
        assertEquals(listOf("/v1/poll"), calls)
    }
}

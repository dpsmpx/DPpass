package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.CompiledConfig
import com.dpsmpx.dppass.engine.CompiledServiceCandidate
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.ServiceEndpointMeasurement
import com.dpsmpx.dppass.engine.ServiceProbeEngineSession
import com.dpsmpx.dppass.engine.ServiceRouteEngineSession
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.RestrictionClass
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainEvidence
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceObservation
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.routing.TransportProtocol
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceProbeExecutorTest {
    private val clock = ManualClock(1_000)
    private val profiles = ServiceProfiles(InMemoryBlobStore(), clock)
    private val scheduler = ServiceProbeScheduler(profiles, clock)
    private val executor = ServiceProbeExecutor(profiles, scheduler, clock)
    private val candidate = ProfileId("candidate")
    private val scope = ServiceProbeScope(NetworkContext(NetworkType.WIFI, RestrictionClass.UNKNOWN), 1, ServiceExecutor.XRAY)
    private val session = Session()
    private var current: ServiceProbeSession? = ServiceProbeSession(session, scope)
    private val exact = ServiceSelector("exact", Conditions(domains = listOf(DomainMatcher.Full("game.example"))))
    private val suffix = ServiceSelector("suffix", Conditions(domains = listOf(DomainMatcher.Suffix("video.example"))))
    private val profile = AdaptiveConnectionProfile(
        "p1", "Profile",
        listOf(
            ServiceGroup(
                "g1", "Group", ServiceKind.GAMES, strategy = ServiceStrategy.LOW_LATENCY,
                selectors = listOf(exact, suffix),
            ),
        ),
    )
    private val observation = ServiceObservation(
        RouteQuery(domain = "game.example", port = 443, protocol = TransportProtocol.TCP), DomainEvidence.FLOW_NAME,
    )

    private inner class Session(
        id: ProfileId = candidate, private val latency: Long = 50,
        private val alternatives: List<CompiledServiceCandidate> = emptyList(),
    ) : EngineSession, ServiceProbeEngineSession, ServiceRouteEngineSession {
        override val compiled = CompiledConfig("test", "1", id, "{}", "synthetic-${id.value}", alternatives)
        val candidateCalls = mutableListOf<ProfileId>()
        val mainCalls = mutableListOf<String>()
        val alternateHosts = mutableListOf<String>()
        val routes = mutableMapOf<String, ProfileId>()
        var routeWrites = 0
        var routeRemovalFails = false
        override fun setServiceRoute(host: String, candidate: ProfileId, ttlMillis: Long): Boolean {
            if (serviceCandidates().none { it.profileId == candidate } || ttlMillis !in 1..300_000L) return false
            routes[host] = candidate
            routeWrites++
            return true
        }
        override fun removeServiceRoute(host: String): Boolean {
            if (routeRemovalFails) return false
            routes.remove(host)
            return true
        }
        override fun clearServiceRoutes(): Boolean {
            if (routeRemovalFails) return false
            routes.clear()
            return true
        }
        private var state = EngineState.RUNNING
        override fun state() = state
        override fun stats() = TrafficStats(0, 0)
        override fun serviceProbeAvailable() = state == EngineState.RUNNING
        override suspend fun measureServiceEndpoint(host: String, maxBytes: Int, timeoutMillis: Long): ServiceEndpointMeasurement {
            mainCalls += host
            return ServiceEndpointMeasurement(latency, 128)
        }
        override fun serviceCandidates() = alternatives.takeIf { serviceProbeAvailable() }.orEmpty()
        override suspend fun measureServiceCandidate(candidate: ProfileId, host: String, maxBytes: Int, timeoutMillis: Long): ServiceEndpointMeasurement? {
            if (serviceCandidates().none { it.profileId == candidate }) return null
            candidateCalls += candidate
            alternateHosts += host
            return ServiceEndpointMeasurement(50, 128)
        }
        override suspend fun stop() { state = EngineState.STOPPED }
    }

    private fun enable() {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true).isSuccess)
    }

    private fun approved() = assertNotNull(executor.approve(assertNotNull(current), 1, "exact", "game.example"))

    private fun ticket(): ServiceProbeTicket {
        assertTrue(scheduler.enqueue(scope, 1, observation, "exact", candidate))
        return assertNotNull(scheduler.next(scope))
    }

    private fun success() = ServiceProbeOutcome(ServiceProbeResult.VERIFIED_SUCCESS, 50, 128)

    @Test
    fun automaticPairUsesOnlyExactDomainsAndAppliesOnceAfterTenProbes() = runBlocking {
        assertTrue(
            profiles.replace(
                0, "p1", listOf(profile), true,
                alternativeProbesEnabled = true, automaticAdaptationEnabled = true,
            ).isSuccess,
        )
        // The first edit installs a different profile and deliberately cannot
        // grant automatic consent. Review that exact persisted revision.
        val configured = assertNotNull(profiles.state().valueOrNull())
        assertFalse(configured.automaticAdaptationEnabled)
        val enabled = assertNotNull(ServiceProfileEditor(profiles).automatic(configured, true).valueOrNull())
        assertTrue(enabled.automaticAdaptationEnabled)
        val a = CompiledServiceCandidate(ProfileId("alternate-a"), "dppass:service-probe:0", "sha-a")
        val b = CompiledServiceCandidate(ProfileId("alternate-b"), "dppass:service-probe:1", "sha-b")
        val active = Session(candidate, 250, listOf(a, b))
        val owner = ServiceProbeController(profiles, scheduler, executor, configurationRevision = { 3L }, clock = clock)
        owner.bind(active) { scope }
        assertEquals(ServiceAutomaticState.ENABLED, owner.automaticState())
        repeat(10) { index ->
            assertTrue(owner.automaticDue(active))
            assertEquals(ServiceProbeRequestStatus.RECORDED, owner.automaticStep(active)?.status)
            assertFalse(owner.automaticDue(active))
            assertNull(owner.automaticStep(active))
            if (index < 9) assertTrue(active.routes.isEmpty())
            clock.advance(ServiceProbeController.AUTO_INTERVAL_MILLIS)
        }
        assertEquals(List(5) { "game.example" }, active.mainCalls)
        assertEquals(List(5) { "game.example" }, active.alternateHosts)
        assertEquals(List(5) { a.profileId }, active.candidateCalls)
        assertEquals(a.profileId, active.routes["game.example"])
        assertTrue(owner.routeStatuses().single().automatic)
        assertEquals(1, active.routeWrites)
        assertNull(owner.automaticStep(active))
        // Restore base routes suppresses automatic mode for this reviewed revision.
        assertTrue(owner.clearRoutes())
        assertTrue(active.routes.isEmpty())
        assertEquals(ServiceAutomaticState.PAUSED, owner.automaticState())
        clock.advance(ServiceProbeScheduler.HOUR)
        assertNull(owner.automaticStep(active))
        assertEquals(5, active.candidateCalls.size)
    }

    @Test
    fun automaticPairSharesManualBudgetAndDoesNotRunWithoutSeparateConsent() = runBlocking {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true, alternativeProbesEnabled = true).isSuccess)
        val a = CompiledServiceCandidate(ProfileId("alternate-a"), "dppass:service-probe:0", "sha-a")
        val active = Session(candidate, 250, listOf(a))
        val owner = ServiceProbeController(profiles, scheduler, executor, configurationRevision = { 3L }, clock = clock)
        owner.bind(active) { scope }
        assertEquals(ServiceAutomaticState.OFF, owner.automaticState())
        assertNull(owner.automaticStep(active))
        repeat(3) {
            assertEquals(ServiceProbeRequestStatus.RECORDED, owner.run(owner.choices(1).single()).status)
            clock.advance(61_000)
        }
        val saved = assertNotNull(profiles.state().valueOrNull())
        assertTrue(ServiceProfileEditor(profiles).automatic(saved, true).isSuccess)
        // The shared hourly spending is not reset when consent changes.
        assertEquals(ServiceAutomaticState.ENABLED, owner.automaticState())
        assertNull(owner.automaticStep(active))
        assertTrue(active.candidateCalls.isEmpty())
        clock.advance(ServiceProbeScheduler.HOUR)
        assertEquals(ServiceProbeRequestStatus.RECORDED, owner.automaticStep(active)?.status)
        assertEquals(4, active.mainCalls.size)
    }

    @Test
    fun automaticRevocationDuringIoPreventsRecordingAndNextRequest() = runBlocking {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true, alternativeProbesEnabled = true).isSuccess)
        val saved = assertNotNull(profiles.state().valueOrNull())
        val enabled = assertNotNull(ServiceProfileEditor(profiles).automatic(saved, true).valueOrNull())
        val alt = CompiledServiceCandidate(ProfileId("alternate"), "dppass:service-probe:0", "sha")
        val active = Session(candidate, 250, listOf(alt))
        var calls = 0
        val owner = ServiceProbeController(
            profiles, scheduler, executor,
            transport = ServiceProbeTransport { _, _, _, _ ->
                calls++
                assertTrue(ServiceProfileEditor(profiles).automatic(enabled, false).isSuccess)
                success()
            },
            configurationRevision = { 3L }, clock = clock,
        )
        owner.bind(active) { scope }
        assertEquals(ServiceProbeRequestStatus.STALE, owner.automaticStep(active)?.status)
        assertEquals(ServiceAutomaticState.OFF, owner.automaticState())
        clock.advance(61_000)
        assertNull(owner.automaticStep(active))
        assertEquals(1, calls)
        assertTrue(active.routes.isEmpty())
        assertTrue(active.candidateCalls.isEmpty())
    }

    @Test
    fun temporaryRouteRequiresFreshEvidenceAndRevokesOnNetworkChange() = runBlocking {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true, alternativeProbesEnabled = true).isSuccess)
        val alt = CompiledServiceCandidate(ProfileId("alternate"), "dppass:service-probe:0", "sha")
        val active = Session(candidate, 250, listOf(alt))
        val owner = ServiceProbeController(profiles, scheduler, executor, configurationRevision = { 3L }, clock = clock)
        owner.bind(active) { scope }
        fun review() = owner.choices(1).single()
        assertNull(owner.prepareRoute(review()))
        repeat(5) {
            assertTrue(
                owner.runBatch(assertNotNull(owner.prepareBatch(review()))).rows.all {
                    it.result.status == ServiceProbeRequestStatus.RECORDED
                },
            )
            clock.advance(61_000)
        }
        val route = assertNotNull(owner.prepareRoute(review()))
        assertEquals(alt.profileId, route.candidate)
        val applied = owner.applyRoute(route)
        assertEquals(ServiceRouteApplyStatus.APPLIED, applied.status)
        assertTrue(applied.ttlMillis in 1..300_000L)
        assertEquals(alt.profileId, active.routes["game.example"])
        assertEquals(ServiceRouteApplyStatus.STALE, owner.applyRoute(route).status)
        assertEquals(1, active.routeWrites)
        assertEquals(alt.profileId, owner.routeStatuses().single().candidate)
        owner.networkChanged(active)
        assertTrue(active.routes.isEmpty())
        assertTrue(owner.routeStatuses().isEmpty())
        assertNull(owner.prepareRoute(review()))
    }

    @Test
    fun routeRemovalFailureIsVisibleAndRetriedWithoutRenewal() = runBlocking {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true, alternativeProbesEnabled = true).isSuccess)
        val alt = CompiledServiceCandidate(ProfileId("alternate"), "dppass:service-probe:0", "sha")
        val active = Session(candidate, 250, listOf(alt))
        val owner = ServiceProbeController(profiles, scheduler, executor, configurationRevision = { 3L }, clock = clock)
        owner.bind(active) { scope }
        fun review() = owner.choices(1).single()
        repeat(5) {
            owner.runBatch(assertNotNull(owner.prepareBatch(review())))
            clock.advance(61_000)
        }
        assertEquals(ServiceRouteApplyStatus.APPLIED, owner.applyRoute(assertNotNull(owner.prepareRoute(review()))).status)
        active.routeRemovalFails = true
        assertFalse(owner.clearRoutes())
        assertTrue(owner.routeStatuses().single().removalPending)
        assertEquals(ServiceRouteApplyStatus.BUSY, owner.applyRoute(assertNotNull(owner.prepareRoute(review()))).status)
        active.routeRemovalFails = false
        owner.reconcileRoutes()
        assertTrue(owner.routeStatuses().isEmpty())
        assertTrue(active.routes.isEmpty())
        assertEquals(1, active.routeWrites)
    }

    @Test
    fun batchUsesExactlyReviewedCandidatesAndSharedHourlyBudget() = runBlocking {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true, alternativeProbesEnabled = true).isSuccess)
        val a = CompiledServiceCandidate(ProfileId("alternate-a"), "dppass:service-probe:0", "sha-a")
        val b = CompiledServiceCandidate(ProfileId("alternate-b"), "dppass:service-probe:1", "sha-b")
        val active = Session(candidate, 250, listOf(a, b))
        val owner = ServiceProbeController(profiles, scheduler, executor, configurationRevision = { 3L }, clock = clock)
        owner.bind(active) { scope }
        fun review() = assertNotNull(owner.prepareBatch(owner.choices(1).single()))
        val batch = review()
        assertEquals(listOf(candidate, a.profileId, b.profileId), batch.candidates)
        assertEquals(3 * ServiceProbeScheduler.MAX_PROBE_BYTES, batch.maxStreamBytes)
        assertEquals(3 * ServiceProbeScheduler.PROBE_DEADLINE_MILLIS, batch.maxIoMillis)
        val progress = mutableListOf<ServiceProbeBatchRow>()
        val first = owner.runBatch(batch, onProgress = { progress += it })
        assertEquals(ServiceProbeBatchStatus.COMPLETED, first.status)
        assertEquals(first.rows, progress)
        assertTrue(first.rows.all { it.result.status == ServiceProbeRequestStatus.RECORDED })
        assertEquals(listOf(a.profileId, b.profileId), active.candidateCalls)
        assertEquals(ServiceProbeBatchStatus.STALE, owner.runBatch(batch).status)
        val rateLimited = owner.runBatch(review())
        assertTrue(rateLimited.rows.all { it.result.status == ServiceProbeRequestStatus.LIMIT })
        repeat(3) {
            clock.advance(61_000)
            assertTrue(owner.runBatch(review()).rows.all { it.result.status == ServiceProbeRequestStatus.RECORDED })
        }
        clock.advance(61_000)
        assertTrue(owner.runBatch(review()).rows.all { it.result.status == ServiceProbeRequestStatus.LIMIT })
        assertEquals(8, active.candidateCalls.size)
        assertEquals(EngineState.RUNNING, active.state())
    }

    @Test
    fun batchStopDoesNotSpendUnstartedCandidateBudget() = runBlocking {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true, alternativeProbesEnabled = true).isSuccess)
        val a = CompiledServiceCandidate(ProfileId("alternate-a"), "dppass:service-probe:0", "sha-a")
        val active = Session(candidate, 250, listOf(a))
        val owner = ServiceProbeController(profiles, scheduler, executor, configurationRevision = { 3L }, clock = clock)
        owner.bind(active) { scope }
        var stop = false
        val batch = assertNotNull(owner.prepareBatch(owner.choices(1).single()))
        val result = owner.runBatch(batch, shouldStop = { stop }, onProgress = { stop = true })
        assertEquals(ServiceProbeBatchStatus.CANCELLED, result.status)
        assertEquals(listOf(candidate), result.rows.map { it.candidate })
        assertTrue(active.candidateCalls.isEmpty())
        val alternative = owner.alternatives(owner.choices(1).single()).single()
        assertEquals(ServiceProbeRequestStatus.RECORDED, owner.run(alternative).status)
        assertEquals(listOf(a.profileId), active.candidateCalls)
    }

    @Test
    fun batchStopsOnNetworkOrConfigurationChangeAndCannotInterleaveManualProbe() = runBlocking {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true, alternativeProbesEnabled = true).isSuccess)
        val a = CompiledServiceCandidate(ProfileId("alternate-a"), "dppass:service-probe:0", "sha-a")
        val active = Session(candidate, 250, listOf(a))
        var configuration = 3L
        val owner = ServiceProbeController(profiles, scheduler, executor, configurationRevision = { configuration }, clock = clock)
        owner.bind(active) { scope }
        fun review() = assertNotNull(owner.prepareBatch(owner.choices(1).single()))
        val initial = owner.runBatch(review(), onProgress = {
            val concurrent = owner.alternatives(owner.choices(1).single()).single()
            assertEquals(ServiceProbeRequestStatus.BUSY, owner.run(concurrent).status)
            owner.networkChanged(active)
        })
        assertEquals(ServiceProbeBatchStatus.STALE, initial.status)
        assertEquals(1, initial.rows.size)
        assertTrue(active.candidateCalls.isEmpty())
        clock.advance(61_000)
        val next = owner.runBatch(review(), onProgress = { configuration++ })
        assertEquals(ServiceProbeBatchStatus.STALE, next.status)
        assertTrue(active.candidateCalls.isEmpty())
        assertNull(owner.prepareBatch(owner.choices(1).single()))
    }

    @Test
    fun batchRevocationDuringIoPreventsFurtherRequestsAndRecording() = runBlocking {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true, alternativeProbesEnabled = true).isSuccess)
        val alt = CompiledServiceCandidate(ProfileId("alternate"), "dppass:service-probe:0", "sha")
        val active = Session(candidate, 250, listOf(alt))
        val owner = ServiceProbeController(
            profiles, scheduler, executor,
            transport = ServiceProbeTransport { _, _, _, _ ->
                val saved = assertNotNull(profiles.state().valueOrNull())
                assertTrue(ServiceProfileEditor(profiles).alternatives(saved, false).isSuccess)
                success()
            },
            configurationRevision = { 3L }, clock = clock,
        )
        owner.bind(active) { scope }
        val batch = assertNotNull(owner.prepareBatch(owner.choices(1).single()))
        val result = owner.runBatch(batch)
        assertEquals(ServiceProbeBatchStatus.STALE, result.status)
        assertEquals(ServiceProbeRequestStatus.STALE, result.rows.single().result.status)
        assertTrue(active.candidateCalls.isEmpty())
        assertTrue(owner.compare(owner.choices(2).single()).candidates.isEmpty())
        assertNull(owner.prepareBatch(owner.choices(2).single()))
    }

    @Test
    fun alternativeChoiceUsesSharedBudgetAndNeverReplacesSession() = runBlocking {
        assertTrue(profiles.replace(0, "p1", listOf(profile), true, alternativeProbesEnabled = true).isSuccess)
        val alt = CompiledServiceCandidate(ProfileId("alternate"), "dppass:service-probe:0", "alt-sha")
        val owner = ServiceProbeController(profiles, scheduler, executor, configurationRevision = { 3L }, clock = clock)
        val active = Session(candidate, 250, listOf(alt))
        owner.bind(active) { scope }
        fun review() = owner.choices(1).single()
        repeat(5) {
            assertEquals(ServiceProbeRequestStatus.RECORDED, owner.run(review()).status)
            val reviewed = owner.alternatives(review()).single()
            assertEquals(alt.profileId, reviewed.candidate)
            assertEquals(ServiceProbeRequestStatus.RECORDED, owner.run(reviewed).status)
            clock.advance(61_000)
        }
        assertEquals(5, active.candidateCalls.size)
        assertEquals(candidate, active.compiled.profileId)
        assertEquals(EngineState.RUNNING, active.state())
        assertEquals(alt.profileId, owner.compare(review()).suggested)
        val stale = owner.alternatives(review()).single()
        val saved = assertNotNull(profiles.state().valueOrNull())
        assertTrue(ServiceProfileEditor(profiles).alternatives(saved, false).isSuccess)
        assertEquals(ServiceProbeRequestStatus.STALE, owner.run(stale).status)
        assertTrue(owner.alternatives(owner.choices(2).single()).isEmpty())
        assertEquals(5, active.candidateCalls.size)
    }

    @Test
    fun comparisonSurvivesOnlyComparableManualServerSwitches() = runBlocking {
        enable()
        var revision = 3L
        val owner = ServiceProbeController(profiles, scheduler, executor, configurationRevision = { revision }, clock = clock)
        val fast = Session(ProfileId("fast"), 50)
        val slow = Session(ProfileId("slow"), 250)
        fun reviewed() = owner.choices(1).single()
        owner.bind(fast) { scope }
        repeat(5) {
            assertEquals(ServiceProbeRequestStatus.RECORDED, owner.run(reviewed()).status)
            clock.advance(61_000)
        }
        owner.unbind(fast)
        owner.bind(slow) { scope }
        repeat(5) {
            assertEquals(ServiceProbeRequestStatus.RECORDED, owner.run(reviewed()).status)
            clock.advance(61_000)
        }
        val result = owner.compare(reviewed())
        assertEquals(listOf(ProfileId("fast"), ProfileId("slow")), result.candidates.map { it.profileId })
        assertEquals(ProfileId("fast"), result.suggested)
        revision++
        assertTrue(owner.compare(reviewed()).candidates.isEmpty())
        owner.unbind(slow)
        owner.bind(slow) { scope }
        assertTrue(owner.compare(reviewed()).candidates.isEmpty())
    }

    @Test
    fun manualChoiceUsesProductionTransportOnceAndRespectsBudget() = runBlocking {
        enable()
        val owner = ServiceProbeController(profiles, scheduler, executor)
        assertTrue(owner.choices(1).isEmpty())
        owner.bind(session) { scope }
        val choice = owner.choices(1).single()
        assertEquals("game.example", choice.host)
        assertEquals(ServiceProbeRequestResult(ServiceProbeRequestStatus.RECORDED, 50, 128), owner.run(choice))
        clock.advance(61_000)
        assertEquals(ServiceProbeRequestStatus.STALE, owner.run(choice).status)
        repeat(ServiceProbeScheduler.MAX_PROBES_HOUR - 1) {
            assertEquals(ServiceProbeRequestStatus.RECORDED, owner.run(owner.choices(1).single()).status)
            clock.advance(61_000)
        }
        owner.clearObservations()
        assertEquals(ServiceProbeRequestStatus.LIMIT, owner.run(owner.choices(1).single()).status)
    }

    @Test
    fun reviewedChoiceExpiresOnNetworkChangeAndOwnerReplacement() = runBlocking {
        enable()
        val owner = ServiceProbeController(profiles, scheduler, executor)
        owner.bind(session) { scope }
        val before = owner.choices(1).single()
        owner.networkChanged(session)
        assertEquals(ServiceProbeRequestStatus.STALE, owner.run(before).status)
        val old = owner.choices(1).single()
        val next = Session()
        owner.bind(next) { scope }
        owner.unbind(session)
        assertEquals(ServiceProbeRequestStatus.STALE, owner.run(old).status)
        val reset = owner.choices(1).single()
        owner.clearObservations()
        assertEquals(ServiceProbeRequestStatus.STALE, owner.run(reset).status)
        val fresh = owner.choices(1).single()
        assertTrue(profiles.replace(1, "p1", listOf(profile), false).isSuccess)
        assertEquals(ServiceProbeRequestStatus.STALE, owner.run(fresh).status)
        assertTrue(owner.choices(2).isEmpty())
        owner.unbind(next)
    }

    @Test
    fun manualRequestNeverConsumesUnrelatedQueuedJob() = runBlocking {
        enable()
        val owner = ServiceProbeController(profiles, scheduler, executor)
        owner.bind(session) { scope }
        assertTrue(scheduler.enqueue(scope, 1, observation, "exact", ProfileId("other")))
        assertEquals(ServiceProbeRequestStatus.RECORDED, owner.run(owner.choices(1).single()).status)
        assertEquals(ProfileId("other"), scheduler.next(scope)?.key?.candidate)
    }

    @Test
    fun onlyExplicitExactDomainAndCurrentXrayMayBeApproved() {
        assertNull(executor.approve(assertNotNull(current), 0, "exact", "game.example"))
        enable()
        val live = assertNotNull(current)
        assertNotNull(executor.approve(live, 1, "exact", "game.example"))
        assertNull(executor.approve(live, 1, "suffix", "a.video.example"))
        assertNull(executor.approve(live, 1, "exact", "https://game.example/"))
        assertNull(executor.approve(live, 1, "exact", "other.example"))
        assertNull(executor.approve(live.copy(scope = scope.copy(executor = ServiceExecutor.ROOT)), 1, "exact", "game.example"))
    }

    @Test
    fun consumesExactTicketOnceAndSuppliesRemainingBudget() = runBlocking {
        enable()
        val approval = approved()
        val t = ticket()
        clock.advance(250)
        var calls = 0
        val transport = ServiceProbeTransport { s, host, bytes, remaining ->
            calls++
            assertTrue(s === session)
            assertEquals("game.example", host)
            assertEquals(t.maxBytes, bytes)
            assertEquals(9_750L, remaining)
            success()
        }
        assertEquals(ServiceProbeExecution.RECORDED, executor.execute(t, approval, { current }, transport))
        assertEquals(ServiceProbeExecution.REJECTED, executor.execute(t, approval, { current }, transport))
        assertEquals(1, calls)
        assertEquals(1L, scheduler.score(scope, 1, observation, "exact", candidate, .4)?.observations)
    }

    @Test
    fun refusesStaleOwnerAndConsentBeforeIo() = runBlocking {
        enable()
        val approval = approved()
        val t = ticket()
        current = ServiceProbeSession(Session(), scope)
        var calls = 0
        val transport = ServiceProbeTransport { _, _, _, _ -> calls++; success() }
        assertEquals(ServiceProbeExecution.REJECTED, executor.execute(t, approval, { current }, transport))
        current = ServiceProbeSession(session, scope)
        clock.advance(61_000)
        val second = ticket()
        assertTrue(profiles.replace(1, "p1", listOf(profile), false).isSuccess)
        assertEquals(ServiceProbeExecution.REJECTED, executor.execute(second, approval, { current }, transport))
        assertEquals(0, calls)
    }

    @Test
    fun staleCompletionCannotReenterOldEpochAndConcurrentExecutionIsBusy() = runBlocking {
        enable()
        val approval = approved()
        val t = ticket()
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val result = async {
            executor.execute(
                t, approval, { current },
                ServiceProbeTransport { _, _, _, _ ->
                    entered.complete(Unit)
                    release.await()
                    success()
                },
            )
        }
        entered.await()
        val nextScope = scope.copy(generation = 2)
        current = ServiceProbeSession(session, nextScope)
        assertTrue(scheduler.enter(nextScope))
        assertTrue(scheduler.enqueue(nextScope, 1, observation, "exact", candidate))
        val next = assertNotNull(scheduler.next(nextScope))
        val nextApproval = approved()
        assertEquals(
            ServiceProbeExecution.BUSY,
            executor.execute(
                next, nextApproval, { current },
                ServiceProbeTransport { _, _, _, _ -> error("concurrent I/O") },
            ),
        )
        release.complete(Unit)
        assertEquals(ServiceProbeExecution.REJECTED, result.await())
        assertTrue(scheduler.isCurrent(nextScope, next))
        assertEquals(
            ServiceProbeExecution.RECORDED,
            executor.execute(
                next, nextApproval, { current },
                ServiceProbeTransport { _, _, _, _ -> success() },
            ),
        )
    }

    @Test
    fun cancellationAndOversizedResultDoNotProduceEvidence() = runBlocking {
        enable()
        val approval = approved()
        val t = ticket()
        val entered = CompletableDeferred<Unit>()
        val job = async {
            executor.execute(
                t, approval, { current },
                ServiceProbeTransport { _, _, _, _ ->
                    entered.complete(Unit)
                    CompletableDeferred<Unit>().await()
                    success()
                },
            )
        }
        entered.await()
        job.cancelAndJoin()
        assertFalse(scheduler.isCurrent(scope, t))
        clock.advance(61_000)
        val second = ticket()
        assertEquals(
            ServiceProbeExecution.REJECTED,
            executor.execute(
                second, approval, { current },
                ServiceProbeTransport { _, _, _, _ -> success().copy(transferredBytes = second.maxBytes + 1) },
            ),
        )
        assertEquals(0L, scheduler.score(scope, 1, observation, "exact", candidate, .4)?.observations)
    }
}

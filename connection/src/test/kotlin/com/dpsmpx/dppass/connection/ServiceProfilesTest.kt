package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.RestrictionClass
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainEvidence
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceObservation
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceProfilesTest {
    private val clock = ManualClock(1_000)
    private val network = NetworkContext(NetworkType.OTHER, RestrictionClass.UNKNOWN)
    private val observed = ServiceObservation(RouteQuery(domain = "game.example"), DomainEvidence.FLOW_NAME)
    private val profile = AdaptiveConnectionProfile(
        "games", "Games",
        listOf(
            ServiceGroup(
                "game", "Game", ServiceKind.GAMES, strategy = ServiceStrategy.LOW_LATENCY,
                selectors = listOf(ServiceSelector("rule-game", Conditions(domains = listOf(DomainMatcher.Full("game.example"))))),
            ),
        ),
        60_000,
    )

    @Test
    fun codecAndRevisionSurviveReopen() {
        val raw = InMemoryBlobStore()
        val service = ServiceProfiles(raw, clock)
        assertEquals(0L, service.state().valueOrNull()?.revision)
        assertNull(raw.read(ServiceProfiles.KEY).valueOrNull())
        val saved = assertNotNull(service.replace(0, "games", listOf(profile), true).valueOrNull())
        assertEquals(1L, saved.revision)
        assertEquals(saved, ServiceProfiles(raw, clock).state().valueOrNull())
        assertIs<Outcome.Failure>(service.replace(0, "games", listOf(profile), false))
        assertEquals(saved, service.state().valueOrNull())
        assertIs<Outcome.Failure>(service.replace(1, "missing", listOf(profile), true))
        assertEquals(saved, service.state().valueOrNull())
        assertEquals(saved, ServiceProfileCodec.decode(assertNotNull(ServiceProfileCodec.encode(saved).valueOrNull())).valueOrNull())
    }

    @Test
    fun corruptionAndWriteFailureNeverBecomeEmptyPolicy() {
        val raw = InMemoryBlobStore()
        val broken = "{broken".encodeToByteArray()
        assertTrue(raw.write(ServiceProfiles.KEY, broken).isSuccess)
        val service = ServiceProfiles(raw, clock)
        assertIs<Outcome.Failure>(service.state())
        assertIs<Outcome.Failure>(service.replace(0, "games", listOf(profile), true))
        assertTrue(broken.contentEquals(raw.read(ServiceProfiles.KEY).valueOrNull()))
        val empty = InMemoryBlobStore()
        val failing = object : BlobStore by empty {
            override fun write(key: String, bytes: ByteArray): Outcome<Unit> =
                Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "synthetic")
        }
        val dest = ServiceProfiles(failing, clock)
        assertIs<Outcome.Failure>(dest.replace(0, "games", listOf(profile), true))
        assertEquals(0L, dest.state().valueOrNull()?.revision)
        assertNull(empty.read(ServiceProfiles.KEY).valueOrNull())
    }

    @Test
    fun learningConsentRevisionTimeAndNetworkIsolation() {
        val raw = InMemoryBlobStore()
        val service = ServiceProfiles(raw, clock)
        assertTrue(service.replace(0, "games", listOf(profile), false).isSuccess)
        assertEquals(false, service.observe(1, observed, network, ServiceExecutor.XRAY).valueOrNull())
        assertTrue(service.replace(1, "games", listOf(profile), true).isSuccess)
        assertEquals(false, service.observe(1, observed, network, ServiceExecutor.XRAY).valueOrNull())
        assertEquals(false, service.observe(2, observed.copy(domainEvidence = DomainEvidence.DNS_HINT), network, ServiceExecutor.XRAY).valueOrNull())
        assertEquals(true, service.observe(2, observed, network, ServiceExecutor.XRAY).valueOrNull())
        assertEquals(false, service.observe(2, observed, network, ServiceExecutor.XRAY).valueOrNull())
        assertEquals(true, service.observe(2, observed, network, ServiceExecutor.ROOT).valueOrNull())
        clock.advance(1_000)
        assertEquals(true, service.observe(2, observed, network, ServiceExecutor.XRAY).valueOrNull())
        assertEquals(listOf(2, 1), service.summaries().valueOrNull()?.map { it.observations })
        assertTrue(ServiceProfiles(raw, clock).summaries().valueOrNull()!!.isEmpty())
        clock.advance(60_000)
        assertTrue(service.summaries().valueOrNull()!!.isEmpty())
        assertEquals(true, service.observe(2, observed, network, ServiceExecutor.XRAY).valueOrNull())
        assertTrue(service.replace(2, "games", listOf(profile), false).isSuccess)
        assertTrue(service.summaries().valueOrNull()!!.isEmpty())
        assertEquals(ServiceAccess.KEEP_BASE_POLICY, service.decide(observed).valueOrNull()?.decision?.access)
    }

    @Test
    fun reviewSuggestionsAreScopedDismissibleAndRequireFreshConsent() {
        val service = ServiceProfiles(InMemoryBlobStore(), clock)
        val off = profile.copy(groups = profile.groups.map { it.copy(strategy = ServiceStrategy.OFF) })
        val saved = assertNotNull(service.replace(0, off.id, listOf(off), true).valueOrNull())
        repeat(5) {
            assertTrue(service.observe(saved.revision, observed, network, ServiceExecutor.XRAY).valueOrNull() == true)
            assertTrue(service.observe(saved.revision, observed, network, ServiceExecutor.ROOT).valueOrNull() == true)
            clock.advance(1_000)
        }
        assertTrue(assertNotNull(service.learningReport(saved.revision).valueOrNull()).reviews.none { it.suggested })
        repeat(5) {
            service.observe(saved.revision, observed, network, ServiceExecutor.XRAY)
            clock.advance(1_000)
        }
        val report = assertNotNull(service.learningReport(saved.revision).valueOrNull())
        val proposal = report.reviews.single { it.suggested }
        assertEquals(10, proposal.summary.observations)
        assertEquals(ServiceExecutor.XRAY, proposal.summary.key.executor)
        assertEquals(saved, service.state().valueOrNull())
        assertFalse(service.dismissLearningReview(saved.revision - 1, proposal.summary.key))
        assertTrue(service.dismissLearningReview(saved.revision, proposal.summary.key))
        assertTrue(assertNotNull(service.learningReport(saved.revision).valueOrNull()).reviews.none { it.suggested })
        assertIs<Outcome.Failure>(service.acceptLearningReview(saved.revision, proposal.summary.key))
        service.clearLearning()
        repeat(10) {
            service.observe(saved.revision, observed, network, ServiceExecutor.XRAY)
            clock.advance(1_000)
        }
        assertTrue(assertNotNull(service.learningReport(saved.revision).valueOrNull()).reviews.single().suggested)
        val applied = assertNotNull(service.acceptLearningReview(saved.revision, proposal.summary.key).valueOrNull())
        assertEquals(saved.revision + 1, applied.revision)
        assertEquals(off.groups.single().copy(strategy = ServiceStrategy.BALANCED), applied.profiles.single().groups.single())
        assertTrue(assertNotNull(service.learningReport(applied.revision).valueOrNull()).reviews.isEmpty())
        assertIs<Outcome.Failure>(service.acceptLearningReview(saved.revision, proposal.summary.key))
    }

    @Test
    fun reviewExpiresAndCustomOptOutIsNotSuggested() {
        val service = ServiceProfiles(InMemoryBlobStore(), clock)
        val off = profile.copy(groups = profile.groups.map { it.copy(strategy = ServiceStrategy.OFF) })
        val saved = assertNotNull(service.replace(0, off.id, listOf(off), true).valueOrNull())
        repeat(10) { service.observe(saved.revision, observed, network, ServiceExecutor.XRAY); clock.advance(1_000) }
        val key = assertNotNull(service.learningReport(saved.revision).valueOrNull()).reviews.single().summary.key
        clock.advance(60_000)
        assertIs<Outcome.Failure>(service.acceptLearningReview(saved.revision, key))
        val custom = off.copy(groups = off.groups.map { it.copy(kind = ServiceKind.CUSTOM) })
        val next = assertNotNull(service.replace(saved.revision, custom.id, listOf(custom), true).valueOrNull())
        repeat(10) { service.observe(next.revision, observed, network, ServiceExecutor.XRAY); clock.advance(1_000) }
        assertFalse(assertNotNull(service.learningReport(next.revision).valueOrNull()).reviews.single().suggested)
        assertIs<Outcome.Failure>(service.acceptLearningReview(next.revision, key))
        val revoked = assertNotNull(service.replace(next.revision, custom.id, listOf(custom), false).valueOrNull())
        assertIs<Outcome.Failure>(service.learningReport(revoked.revision))
    }

    @Test
    fun automaticConsentMigratesOffAndRequiresReviewAfterEditing() {
        val raw = InMemoryBlobStore()
        val service = ServiceProfiles(raw, clock)
        val encoded = assertNotNull(
            ServiceProfileCodec.encode(ServiceProfileState(learningEnabled = true, alternativeProbesEnabled = true)).valueOrNull(),
        ).decodeToString()
        val v3 = encoded.replace("\"version\":4", "\"version\":3").replace(",\"automatic_adaptation\":false", "")
        assertTrue(raw.write(ServiceProfiles.KEY, v3.encodeToByteArray()).isSuccess)
        val initial = assertNotNull(service.state().valueOrNull())
        assertFalse(initial.automaticAdaptationEnabled)
        val editor = ServiceProfileEditor(service)
        val enabled = assertNotNull(editor.automatic(initial, true).valueOrNull())
        assertEquals(enabled.revision, service.automaticRevision())
        assertTrue(ServiceProfiles(raw, clock).state().valueOrNull()!!.automaticAdaptationEnabled)
        val edited = assertNotNull(editor.rename(enabled, "Edited").valueOrNull())
        assertFalse(edited.automaticAdaptationEnabled)
        val restored = assertNotNull(editor.automatic(edited, true).valueOrNull())
        val disabled = assertNotNull(editor.alternatives(restored, false).valueOrNull())
        assertFalse(disabled.automaticAdaptationEnabled)
        assertNull(service.automaticRevision())
    }

    @Test
    fun alternativeConsentMigratesOffAndRevokingLearningDisablesIt() {
        val raw = InMemoryBlobStore()
        val service = ServiceProfiles(raw, clock)
        val encoded = assertNotNull(ServiceProfileCodec.encode(ServiceProfileState(learningEnabled = true)).valueOrNull()).decodeToString()
        val v2 = encoded.replace("\"version\":4", "\"version\":2").replace(",\"alternative_probes\":false", "").replace(",\"automatic_adaptation\":false", "")
        assertTrue(raw.write(ServiceProfiles.KEY, v2.encodeToByteArray()).isSuccess)
        val initial = assertNotNull(service.state().valueOrNull())
        assertFalse(initial.alternativeProbesEnabled)
        val editor = ServiceProfileEditor(service)
        val enabled = assertNotNull(editor.alternatives(initial, true).valueOrNull())
        assertTrue(service.alternativesAllowed(enabled.revision))
        assertTrue(ServiceProfiles(raw, clock).state().valueOrNull()!!.alternativeProbesEnabled)
        val disabled = assertNotNull(editor.learning(enabled, false).valueOrNull())
        assertFalse(disabled.alternativeProbesEnabled)
        val resumed = assertNotNull(editor.learning(disabled, true).valueOrNull())
        assertFalse(resumed.alternativeProbesEnabled)
    }

    @Test
    fun firewallConsentIsSeparateAndLegacyProfilesNeverEnableIt() {
        val raw = InMemoryBlobStore()
        val service = ServiceProfiles(raw, clock)
        val encoded = assertNotNull(ServiceProfileCodec.encode(ServiceProfileState()).valueOrNull()).decodeToString()
        val legacy = encoded.replace("\"version\":4", "\"version\":1")
            .replace(",\"firewall\":false", "").replace(",\"alternative_probes\":false", "").replace(",\"automatic_adaptation\":false", "")
        assertTrue(raw.write(ServiceProfiles.KEY, legacy.encodeToByteArray()).isSuccess)
        val initial = assertNotNull(service.state().valueOrNull())
        assertFalse(initial.firewallEnabled)
        val enabled = assertNotNull(ServiceProfileEditor(service).firewall(initial, true).valueOrNull())
        assertTrue(enabled.firewallEnabled)
        val edited = assertNotNull(ServiceProfileEditor(service).learning(enabled, true).valueOrNull())
        assertTrue(edited.firewallEnabled)
        assertTrue(ServiceProfiles(raw, clock).state().valueOrNull()!!.firewallEnabled)
        assertFalse(ServiceProfileEditor(service).firewall(enabled, false).isSuccess)
        val disabled = assertNotNull(ServiceProfileEditor(service).firewall(edited, false).valueOrNull())
        assertFalse(disabled.firewallEnabled)
        assertTrue(disabled.learningEnabled)
    }

    @Test
    fun codecRejectsUnknownFieldsAndDuplicateIds() {
        val state = ServiceProfileState(1, "games", listOf(profile), true)
        val bytes = assertNotNull(ServiceProfileCodec.encode(state).valueOrNull())
        val extra = bytes.decodeToString().dropLast(1) + ",\"unexpected\":true}"
        assertIs<Outcome.Failure>(ServiceProfileCodec.decode(extra.encodeToByteArray()))
        assertIs<Outcome.Failure>(ServiceProfileCodec.encode(state.copy(profiles = listOf(profile, profile))))
        assertFalse(ServiceProfileCodec.encode(state).valueOrNull()!!.isEmpty())
    }
}

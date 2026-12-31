package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.NetworkContext
import com.dpsmpx.dppass.connection.SessionSupervisor
import com.dpsmpx.dppass.connection.StabilityModel
import com.dpsmpx.dppass.connection.StabilityObservation
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.engine.xray.DnsProbeOutcome
import com.dpsmpx.dppass.engine.xray.DnsProbeResult
import com.dpsmpx.dppass.engine.xray.Ipv6Egress
import com.dpsmpx.dppass.engine.xray.XrayIpv6
import com.dpsmpx.dppass.network.Confidence
import com.dpsmpx.dppass.network.NetworkAssessment
import com.dpsmpx.dppass.network.NetworkProbeEpoch
import com.dpsmpx.dppass.network.NetworkType
import com.dpsmpx.dppass.network.Reachability
import com.dpsmpx.dppass.network.RestrictionClass
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceProbeWindowTest {
    private val epoch = NetworkProbeEpoch()
    private var handle: Long? = 1L
    private var owner = true
    private var quiet = false
    private var regime: NetworkAssessment? = null
    private val model = StabilityModel()
    private val id = ProfileId("test")
    private val supervisor = SessionSupervisor(model, id, NetworkContext.of(null))
    private val window = ServiceProbeWindow(epoch, { handle }, { regime }, { owner }, { quiet })
    private var resets = 0

    private fun failure(n: Long): SessionSupervisor.Decision {
        val probe = assertNotNull(window.begin())
        assertTrue(window.accept(probe, supervisor) { resets++ })
        return supervisor.onObservation(StabilityObservation(false, 5000, timestampMillis = n * 15_000))
    }

    @Test
    fun newRouteStartsFreshEvenWithoutARegimeAndBeforeCallback() {
        assertEquals(SessionSupervisor.Decision.HOLD, failure(1))
        handle = 2L
        assertEquals(SessionSupervisor.Decision.HOLD, failure(2))
        epoch.changed()
        epoch.changed()
        assertEquals(SessionSupervisor.Decision.HOLD, failure(3))
        assertEquals(3, resets)
        assertTrue((4L..8L).any { failure(it) == SessionSupervisor.Decision.RECONNECT })
        assertEquals(3, resets)
    }

    @Test
    fun reclassificationInvalidatesPendingResultWithoutResettingIpv6Budget() {
        regime = NetworkAssessment(
            NetworkType.MOBILE, Reachability.OK, Reachability.OK, Reachability.OK, Reachability.OK, Reachability.OK,
            false, RestrictionClass.NORMAL, Confidence.HIGH, emptyList(),
        )
        assertEquals(SessionSupervisor.Decision.HOLD, failure(1))
        val old = assertNotNull(window.begin())
        regime = regime!!.copy()
        assertFalse(window.accept(old, supervisor) { resets++ })
        assertEquals(SessionSupervisor.Decision.HOLD, failure(2))
        assertEquals(1, resets)
        assertEquals(2L, model.stats(id, NetworkContext.of(regime)).observations)
    }

    @Test
    fun lateResultsCannotResetEvidenceOrAuthorizeRecovery() {
        val probe = assertNotNull(window.begin())
        quiet = true
        assertNull(window.begin())
        assertFalse(window.current(probe))
        quiet = false
        handle = null
        assertNull(window.begin())
        assertFalse(window.current(probe))
        handle = 1L
        epoch.changed()
        assertFalse(window.accept(probe, supervisor) { resets++ })
        val next = assertNotNull(window.begin())
        owner = false
        assertNull(window.begin())
        assertFalse(window.accept(next, supervisor) { resets++ })
        assertEquals(0, resets)
    }

    @Test
    fun handoffDuringIpv6ProbeDropsPartialEvidenceBeforeControl() {
        val probe = assertNotNull(window.begin())
        var calls = 0
        val check = XrayIpv6.probe {
            if (!window.current(probe)) return@probe null
            calls++
            epoch.changed()
            DnsProbeResult(DnsProbeOutcome.UNREACHABLE, 50, 0, "")
        }
        assertEquals(1, calls)
        assertEquals(Ipv6Egress.UNKNOWN, check.egress)
        assertTrue(check.results.isEmpty())
        assertFalse(window.current(probe))
    }

    @Test
    fun observedOutageSeparatesFailuresEvenWhenSystemCallbackIsLate() {
        assertEquals(SessionSupervisor.Decision.HOLD, failure(1))
        handle = null
        assertNull(window.begin())
        handle = 1L
        assertEquals(SessionSupervisor.Decision.HOLD, failure(2))
        assertEquals(2, resets)
    }

    @Test
    fun interruptedProbeCannotBecomeCurrentAgainWhenHandleReturns() {
        val old = assertNotNull(window.begin())
        handle = 2L
        assertFalse(window.current(old))
        handle = 1L
        assertFalse(window.current(old))
        val next = assertNotNull(window.begin())
        assertTrue(window.current(next))
        assertFalse(window.current(old))
        assertTrue(window.current(next))
    }

    @Test
    fun retirementDuringSystemReadInvalidatesTheFinalCheck() {
        var retire = false
        val retiring = ServiceProbeWindow(
            epoch,
            network = {
                if (retire) owner = false
                handle
            },
            { regime }, { owner }, { quiet },
        )
        val probe = assertNotNull(retiring.begin())
        retire = true
        assertFalse(retiring.current(probe))
    }
}

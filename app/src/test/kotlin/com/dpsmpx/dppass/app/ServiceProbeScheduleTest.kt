package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.NetworkContext
import com.dpsmpx.dppass.connection.SessionSupervisor
import com.dpsmpx.dppass.connection.StabilityModel
import com.dpsmpx.dppass.connection.StabilityObservation
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.network.NetworkProbeEpoch
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class ServiceProbeScheduleTest {
    private val clock = ManualClock()
    private val epoch = NetworkProbeEpoch()
    private var handle = 1L
    private val window = ServiceProbeWindow(epoch, { handle }, { null }, { true }, { false })
    private val schedule = ServiceProbeSchedule(clock)
    private val supervisor = SessionSupervisor(StabilityModel(), ProfileId("test"), NetworkContext.of(null))

    private fun change(to: Long) {
        handle = to
        epoch.changed()
        schedule.changed(epoch.begin { handle })
    }

    private fun observe(turn: ServiceProbeSchedule.Turn, success: Boolean): SessionSupervisor.Decision {
        val probe = assertNotNull(window.begin())
        assertTrue(schedule.current(turn, probe.route))
        clock.advance(8_000)
        assertTrue(window.accept(probe, supervisor) {})
        return supervisor.onObservation(StabilityObservation(success, 8_000, timestampMillis = clock.nowMillis()))
    }

    @Test
    fun twoTimeoutsOnNewRouteCanTriggerRecoveryBeforeAutomaticMeasurement() = runBlocking {
        val waiting = async(start = CoroutineStart.UNDISPATCHED) { schedule.next() }
        change(2)
        clock.advance(3_000)
        val first = assertNotNull(withTimeout(1_000) { waiting.await() })
        assertEquals(3_000L, first.due)
        assertEquals(SessionSupervisor.Decision.HOLD, observe(first, false))
        schedule.finish(first, retry = true)
        clock.advance(2_000)
        val second = assertNotNull(schedule.next())
        assertEquals(13_000L, second.due)
        assertEquals(2, second.attempt)
        assertEquals(SessionSupervisor.Decision.RECONNECT, observe(second, false))
        assertEquals(21_000L, clock.nowMillis())
        val check = async(start = CoroutineStart.UNDISPATCHED) { schedule.beforeAssessment() }
        assertFalse(check.isCompleted)
        schedule.finish(second, retry = true)
        withTimeout(1_000) { check.await() }
    }

    @Test
    fun successfulRetryKeepsCurrentSession() = runBlocking {
        change(2)
        clock.advance(3_000)
        val first = assertNotNull(schedule.next())
        assertEquals(SessionSupervisor.Decision.HOLD, observe(first, false))
        schedule.finish(first, retry = true)
        clock.advance(2_000)
        val second = assertNotNull(schedule.next())
        assertEquals(SessionSupervisor.Decision.HOLD, observe(second, true))
        schedule.finish(second)
        assertFalse(supervisor.inBadStreak)
        assertTrue(schedule.current(null, second.route))
    }

    @Test
    fun staleSuccessCannotCancelReturnProbeEvenWhenHandleIsReused() = runBlocking {
        change(2)
        clock.advance(3_000)
        val old = assertNotNull(schedule.next())
        val running = assertNotNull(window.begin())
        change(1)
        change(2)
        schedule.finish(old)
        assertFalse(window.accept(running, supervisor) {})
        assertFalse(schedule.current(old, running.route))
        clock.advance(3_000)
        val fresh = assertNotNull(schedule.next())
        assertEquals(1, fresh.attempt)
        assertTrue(fresh.route.generation > old.route.generation)
        assertEquals(SessionSupervisor.Decision.HOLD, observe(fresh, false))
    }

    @Test
    fun quietPeriodDoesNotConsumeTheNextNetworksProbe() = runBlocking {
        change(2)
        clock.advance(3_000)
        var quiet = true
        val waiting = async(start = CoroutineStart.UNDISPATCHED) { schedule.next { quiet } }
        assertFalse(waiting.isCompleted)
        change(1)
        clock.advance(3_000)
        quiet = false
        val turn = assertNotNull(withTimeout(1_000) { waiting.await() })
        assertEquals(1L, turn.route.handle)
        assertEquals(6_000L, turn.due)
        assertEquals(1, turn.attempt)
    }

    @Test
    fun outageDropsRetryAndWaitingForMeasurementIsBoundedAndCancellable() = runBlocking {
        change(2)
        clock.advance(3_000)
        val first = assertNotNull(schedule.next())
        schedule.finish(first, retry = true)
        withTimeout(1_000) { schedule.beforeAssessment(limitMillis = 1) }
        val check = async(start = CoroutineStart.UNDISPATCHED) { schedule.beforeAssessment() }
        check.cancelAndJoin()
        assertTrue(check.isCancelled)
        schedule.changed(null)
        assertTrue(schedule.current(null, first.route))
        val normal = async(start = CoroutineStart.UNDISPATCHED) { schedule.next() }
        assertFalse(normal.isCompleted)
        normal.cancelAndJoin()
        assertTrue(normal.isCancelled)
    }
}

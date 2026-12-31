package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.ManualClock
import kotlinx.coroutines.Job
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue
import kotlin.test.fail

class ServiceNetworkWatchTest {
    private val clock = ManualClock()
    private val watch = ServiceNetworkWatch<Any>(clock)
    private val first = Any().also(watch::attach)

    private fun observe(handle: Long?, callback: Any = first, job: Job? = null): ServiceNetworkWatch.Event {
        var event: ServiceNetworkWatch.Event? = null
        watch.update(callback, handle) {
            event = it
            job
        }
        return assertNotNull(event)
    }

    @Test
    fun lossCancelsTimerAndRestorationStartsANewPauseEvenForSameHandle() {
        assertNull(observe(1).check)
        val waiting = Job()
        val old = assertNotNull(observe(2, job = waiting).check)
        clock.advance(19_999)
        watch.update(first, 2) { fail("повторный колбэк не должен обнулять паузу") }
        assertTrue(waiting.isActive)
        assertNull(observe(null).check)
        assertTrue(waiting.isCancelled)
        assertNull(old.waitMillis())
        watch.update(first, null) { fail("повтор потери сети") }
        val returned = observe(2)
        assertTrue(returned.restored)
        assertTrue(returned.newNetwork)
        val current = assertNotNull(returned.check)
        clock.advance(1)
        assertEquals(19_999L, current.waitMillis())
        clock.advance(19_999)
        assertFalse(old.tryStart(2))
        assertTrue(current.tryStart(2))
        assertFalse(current.tryStart(2))
    }

    @Test
    fun networkGoneDuringCheckCannotWriteAfterReturn() {
        observe(1)
        val checking = Job()
        val old = assertNotNull(observe(2, job = checking).check)
        clock.advance(20_000)
        assertTrue(old.tryStart(2))
        observe(null)
        assertTrue(checking.isCancelled)
        observe(2)
        assertFalse(old.publish(2) { fail("ответ от прошлого подключения") })
    }

    @Test
    fun restartKeepsDeadlineButRetiresCallbackAndTimer() {
        observe(1)
        val delayed = Job()
        val old = assertNotNull(observe(2, job = delayed).check)
        clock.advance(12_000)
        assertSame(first, watch.detach(keepSchedule = true))
        assertTrue(delayed.isCancelled)
        watch.update(first, null) { fail("событие после снятия колбэка") }
        val second = Any()
        watch.attach(second)
        watch.registrationFailed(first)
        assertTrue(watch.owns(second))
        val next = observe(2, second)
        assertFalse(next.newNetwork)
        assertFalse(next.restored)
        val check = assertNotNull(next.check)
        assertEquals(8_000L, check.waitMillis())
        watch.update(first, 3) { fail("устаревшее событие после замены") }
        clock.advance(8_000)
        assertFalse(old.tryStart(2))
        assertFalse(old.publish(2) { fail("устаревший результат") })
        assertTrue(check.tryStart(2))
    }

    @Test
    fun stopOrRelayForgetsDeadlineButPreservesHourlyLimit() {
        observe(1)
        for (network in 2L..5L) {
            val check = assertNotNull(observe(network).check)
            clock.advance(20_000)
            assertTrue(check.tryStart(network))
        }
        val old = assertNotNull(observe(6).check)
        watch.detach(keepSchedule = false)
        val second = Any()
        watch.attach(second)
        assertNull(observe(6, second).check)
        assertNull(old.waitMillis())
        val check = assertNotNull(observe(7, second).check)
        clock.advance(20_000)
        assertFalse(check.tryStart(7))
        clock.advance(3_600_000)
        assertTrue(check.tryStart(7))
    }

    @Test
    fun physicalNetworkMustMatchBeforeStartAndPublication() {
        observe(1)
        val check = assertNotNull(observe(2).check)
        clock.advance(20_000)
        assertFalse(check.tryStart(null))
        assertFalse(check.tryStart(3))
        assertTrue(check.tryStart(2))
        assertFalse(check.publish(null) { fail("сеть потеряна") })
        assertFalse(check.publish(3) { fail("колбэк смены сети ещё в пути") })
        var writes = 0
        assertTrue(check.publish(2) { writes++ })
        assertEquals(1, writes)
        observe(3)
        observe(2)
        assertFalse(check.publish(2) { fail("прежняя сеть вернулась") })
    }

    @Test
    fun registrationFailureRetiresAlreadyDeliveredEvent() {
        observe(1)
        val inFlight = Job()
        val old = assertNotNull(observe(2, job = inFlight).check)
        watch.registrationFailed(first)
        assertFalse(watch.owns(first))
        assertTrue(inFlight.isCancelled)
        assertNull(old.waitMillis())
        watch.update(first, null) { fail("восстановление после отказа регистрации") }
    }
}

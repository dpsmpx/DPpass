package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.engine.xray.Ipv6Egress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Состояние туннеля для интерфейса (D-34). */
class TunnelStatusTest {
    private val ipv6Profile = ProfileId("ipv6-test")

    private fun ipv6Connected() = TunnelStatus.Connected(ipv6Profile, "test", 0)

    private fun ipv6Note(profile: ProfileId = ipv6Profile) = Ipv6Note(profile, Ipv6Egress.FORWARDED, 1)

    @Test
    fun ipv6CurrentConnectedRevisionAcceptsMatchingEvidence() {
        try {
            TunnelState.set(ipv6Connected())
            val stamp = assertNotNull(TunnelState.captureIpv6Probe(ipv6Profile))
            assertTrue(TunnelState.publishIpv6(stamp, ipv6Note()))
            assertEquals(ipv6Note(), TunnelState.ipv6.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun ipv6CannotCaptureWhenDisconnectedConnectingOrStopping() {
        try {
            for (status in listOf(TunnelStatus.Idle, TunnelStatus.Connecting(null), TunnelStatus.Stopping)) {
                TunnelState.set(status)
                assertNull(TunnelState.captureIpv6Probe(ipv6Profile))
            }
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun ipv6RejectsDifferentProfileAtCaptureAndPublication() {
        try {
            TunnelState.set(ipv6Connected())
            val other = ProfileId("other")
            assertNull(TunnelState.captureIpv6Probe(other))
            val stamp = assertNotNull(TunnelState.captureIpv6Probe(ipv6Profile))
            assertFalse(TunnelState.publishIpv6(stamp, ipv6Note(other)))
            assertNull(TunnelState.ipv6.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun ipv6CannotReviveAfterStopOrFailure() {
        try {
            for (status in listOf(
                TunnelStatus.Stopping,
                TunnelStatus.Idle,
                TunnelStatus.Failed(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test"), trafficBlocked = true),
            )) {
                TunnelState.set(ipv6Connected())
                val stamp = assertNotNull(TunnelState.captureIpv6Probe(ipv6Profile))
                assertTrue(TunnelState.publishIpv6(stamp, ipv6Note()))
                TunnelState.set(status)
                assertNull(TunnelState.ipv6.value)
                assertFalse(TunnelState.publishIpv6(stamp, ipv6Note()))
            }
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun ipv6EqualReplacementInvalidatesOldEvidenceAndInFlightProbe() {
        try {
            TunnelState.set(ipv6Connected())
            val old = assertNotNull(TunnelState.captureIpv6Probe(ipv6Profile))
            assertTrue(TunnelState.publishIpv6(old, ipv6Note()))
            TunnelState.set(ipv6Connected())
            assertNull(TunnelState.ipv6.value)
            val fresh = assertNotNull(TunnelState.captureIpv6Probe(ipv6Profile))
            val note = ipv6Note().copy(atMillis = 2)
            assertTrue(TunnelState.publishIpv6(fresh, note))
            assertFalse(TunnelState.publishIpv6(old, ipv6Note()))
            assertEquals(note, TunnelState.ipv6.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun ipv6NetworkInvalidationRejectsLateProbeEvenWithoutTunnelChange() {
        try {
            TunnelState.set(ipv6Connected())
            val old = assertNotNull(TunnelState.captureIpv6Probe(ipv6Profile))
            assertTrue(TunnelState.publishIpv6(old, ipv6Note()))
            TunnelState.clearIpv6()
            assertNull(TunnelState.ipv6.value)
            TunnelState.clearIpv6()
            val fresh = assertNotNull(TunnelState.captureIpv6Probe(ipv6Profile))
            assertFalse(TunnelState.publishIpv6(old, ipv6Note()))
            assertTrue(TunnelState.publishIpv6(fresh, ipv6Note()))
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun retainedXrayDoesNotClaimTrafficBlockOrOverwriteReplacement() {
        val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test")
        val pending = TunnelStatus.Failed(reason, xrayCleanupPending = true)
        assertTrue(pending.busy)
        assertFalse(pending.rootCleanupPending)
        assertFalse(pending.trafficBlocked)
        val before = TunnelState.snapshot()
        try {
            val owned = checkNotNull(TunnelState.replaceIfCurrent(before, pending))
            TunnelState.set(pending.copy())
            assertFalse(TunnelState.setIfCurrent(owned, TunnelStatus.Idle))
            assertEquals(pending, TunnelState.status.value)
        } finally {
            TunnelState.set(before.status)
        }
    }

    @Test
    fun busyMeansTunnelExistsOrIsComing() {
        assertTrue(TunnelStatus.Connecting(null).busy)
        assertTrue(TunnelStatus.Connected(ProfileId("a"), "A", 0).busy)
        assertFalse(TunnelStatus.Idle.busy)
        assertFalse(TunnelStatus.Stopping.busy)
        assertFalse(TunnelStatus.Failed(Diagnostic.error(DiagCode.ATTEMPTS_EXHAUSTED, "нет")).busy)
    }

    @Test
    fun personalClientControlsRequireIdleAndAllowExplicitStopAfterFailure() {
        val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test")
        val expected = listOf(
            TunnelStatus.Idle to PersonalVpnClientControls(true, false),
            TunnelStatus.Connecting(null) to PersonalVpnClientControls(false, true),
            TunnelStatus.Connected(ProfileId("a"), "DIRECT", 0) to PersonalVpnClientControls(false, true),
            TunnelStatus.Connected(ProfileId("a"), "RELAY", 0) to PersonalVpnClientControls(false, true),
            TunnelStatus.Stopping to PersonalVpnClientControls(false, false),
            TunnelStatus.Failed(reason) to PersonalVpnClientControls(false, true),
            TunnelStatus.Failed(reason, trafficBlocked = true) to PersonalVpnClientControls(false, true),
        )
        expected.forEach { (status, controls) ->
            assertEquals(controls, PersonalVpnClientControls.forStatus(status))
        }
    }

    @Test
    fun rootCleanupFailureRequiresDisconnectWithoutClaimingTunBlock() {
        val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "ROOT cleanup failed")
        val pending = TunnelStatus.Failed(reason, rootCleanupPending = true)
        assertTrue(pending.busy)
        assertFalse(pending.trafficBlocked)
        assertTrue(TunnelStatus.Failed(reason, trafficBlocked = true).busy)
        assertFalse(pending.copy(rootCleanupPending = false).busy)
    }

    @Test
    fun destructionPreservesPendingCleanupAndDoesNotClaimTunBlock() {
        val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "ROOT cleanup failed")
        val connected = TunnelStatus.Connected(ProfileId("root"), "ROOT", 0)
        val pending = TunnelStatus.Failed(reason, rootCleanupPending = true)
        assertEquals(pending, statusAfterServiceDestruction(connected, false, true, reason))
        assertEquals(pending, statusAfterServiceDestruction(pending, true, false, reason))
        assertEquals(TunnelStatus.Idle, statusAfterServiceDestruction(pending, true, true, reason))
        assertEquals(TunnelStatus.Idle, statusAfterServiceDestruction(connected, true, true, reason))
        val blocked = TunnelStatus.Failed(reason, trafficBlocked = true)
        assertEquals(
            blocked.copy(trafficBlocked = false),
            statusAfterServiceDestruction(blocked, true, false, reason),
        )
    }

    @Test
    fun oldDestructionCannotOverwriteEqualNewStatus() {
        try {
            TunnelState.set(TunnelStatus.Connecting(null))
            val old = TunnelState.snapshot()
            TunnelState.set(TunnelStatus.Connecting(null))
            assertFalse(TunnelState.setIfCurrent(old, TunnelStatus.Idle))
            assertEquals(TunnelStatus.Connecting(null), TunnelState.status.value)
            val current = TunnelState.snapshot()
            assertTrue(TunnelState.setIfCurrent(current, TunnelStatus.Idle))
            assertEquals(TunnelStatus.Idle, TunnelState.status.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun stateIsShared() {
        TunnelState.set(TunnelStatus.Connecting("A"))
        assertEquals(TunnelStatus.Connecting("A"), TunnelState.status.value)
        TunnelState.set(TunnelStatus.Idle)
        assertEquals(TunnelStatus.Idle, TunnelState.status.value)
    }

    @Test
    fun personalConnectedRequiresConnecting() {
        try {
            TunnelState.set(TunnelStatus.Idle)
            assertNull(TunnelState.publishPersonalConnected(TunnelState.snapshot(), connected()))
            TunnelState.set(TunnelStatus.Connecting(null))
            assertNotNull(TunnelState.publishPersonalConnected(TunnelState.snapshot(), connected()))
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalConnectedRejectsEqualReplacement() {
        try {
            TunnelState.set(TunnelStatus.Connecting(null))
            val old = TunnelState.snapshot()
            TunnelState.set(TunnelStatus.Connecting(null))
            assertNull(TunnelState.publishPersonalConnected(old, connected()))
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalConnectedCannotOverwriteStop() {
        try {
            TunnelState.set(TunnelStatus.Connecting(null))
            val old = TunnelState.snapshot()
            TunnelState.set(TunnelStatus.Stopping)
            assertNull(TunnelState.publishPersonalConnected(old, connected()))
            assertEquals(TunnelStatus.Stopping, TunnelState.status.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalRecoveryWithdrawsTrafficBeforeStop() {
        try {
            val old = personalConnected()
            assertTrue(TunnelState.personalTraffic(old, sample))
            val next = assertNotNull(TunnelState.beginPersonalRecovery(old, TunnelStatus.Connecting("recovery")))
            assertEquals(TunnelStatus.Connecting("recovery"), next.status)
            assertEquals(Traffic.ZERO, TunnelState.traffic.value)
            assertFalse(TunnelState.personalTraffic(old, sample))
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalRecoveryIsSingleUse() {
        try {
            val old = personalConnected()
            assertNotNull(TunnelState.beginPersonalRecovery(old, TunnelStatus.Connecting(null)))
            assertNull(TunnelState.beginPersonalRecovery(old, TunnelStatus.Connecting(null)))
            assertNull(TunnelState.beginPersonalRecovery(TunnelState.snapshot(), TunnelStatus.Connecting(null)))
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalRecoveryCannotOverwriteStop() {
        try {
            val old = personalConnected()
            TunnelState.set(TunnelStatus.Stopping)
            assertNull(TunnelState.beginPersonalRecovery(old, TunnelStatus.Connecting(null)))
            assertEquals(TunnelStatus.Stopping, TunnelState.status.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalTrafficRejectsOldEqualConnectedStatus() {
        try {
            val old = personalConnected()
            val next = personalConnected()
            assertEquals(old.status, next.status)
            assertTrue(TunnelState.personalTraffic(next, sample))
            assertFalse(TunnelState.personalTraffic(old, Traffic.ZERO))
            assertEquals(sample, TunnelState.traffic.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalTrafficCannotReviveAfterStop() {
        try {
            val old = personalConnected()
            TunnelState.set(TunnelStatus.Stopping)
            assertFalse(TunnelState.personalTraffic(old, sample))
            assertEquals(Traffic.ZERO, TunnelState.traffic.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalFailureClearsTrafficEvenWhenTunRemains() {
        try {
            val old = personalConnected()
            assertTrue(TunnelState.personalTraffic(old, sample))
            val failed = TunnelStatus.Failed(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test"), trafficBlocked = true)
            assertTrue(TunnelState.failPersonal(old, failed))
            assertEquals(failed, TunnelState.status.value)
            assertEquals(Traffic.ZERO, TunnelState.traffic.value)
            assertFalse(TunnelState.personalTraffic(old, sample))
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalFailureCannotOverwriteStopOrIdle() {
        try {
            val old = personalConnected()
            val failed = TunnelStatus.Failed(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test"))
            TunnelState.set(TunnelStatus.Stopping)
            assertFalse(TunnelState.failPersonal(old, failed))
            assertFalse(TunnelState.failPersonal(TunnelState.snapshot(), failed))
            TunnelState.set(TunnelStatus.Idle)
            assertFalse(TunnelState.failPersonal(TunnelState.snapshot(), failed))
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun personalCleanupEvidenceDistinguishesRetryFromPermanentFailure() {
        assertEquals(PersonalCleanup.NONE, personalCleanupState(false, false, false))
        assertEquals(PersonalCleanup.RETRY, personalCleanupState(true, false, false))
        assertEquals(PersonalCleanup.RETRY, personalCleanupState(false, false, true))
        assertEquals(PersonalCleanup.RESTART_REQUIRED, personalCleanupState(false, true, false))
        assertEquals(PersonalCleanup.RESTART_REQUIRED, personalCleanupState(true, true, true))
    }

    @Test
    fun personalRetryIsBusyWithoutClaimingTrafficBlocked() {
        val status = TunnelStatus.Failed(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test"), personalCleanup = PersonalCleanup.RETRY)
        assertTrue(status.busy)
        assertFalse(status.trafficBlocked)
        assertEquals(PersonalVpnClientControls(false, true), PersonalVpnClientControls.forStatus(status))
    }

    @Test
    fun permanentPersonalCleanupDisablesBothConnectAndDisconnect() {
        val status = TunnelStatus.Failed(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test"), personalCleanup = PersonalCleanup.RESTART_REQUIRED)
        assertTrue(status.busy)
        assertEquals(PersonalVpnClientControls(false, false), PersonalVpnClientControls.forStatus(status))
    }

    @Test
    fun unrelatedDestructionCannotClearPersonalCleanup() {
        val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test")
        val status = TunnelStatus.Failed(reason, personalCleanup = PersonalCleanup.RETRY)
        assertEquals(status, statusAfterServiceDestruction(status, true, false, reason))
    }

    @Test
    fun terminalFailureWithdrawsTrafficBeforeNativeStop() {
        try {
            val connected = personalConnected()
            assertTrue(TunnelState.personalTraffic(connected, sample))
            val reason = Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test")
            val pending = TunnelStatus.Failed(reason, trafficBlocked = true, personalCleanup = PersonalCleanup.RETRY)
            val token = assertNotNull(TunnelState.beginPersonalFailure(connected, pending))
            assertEquals(Traffic.ZERO, TunnelState.traffic.value)
            assertFalse(TunnelState.personalTraffic(connected, sample))
            val finished = pending.copy(personalCleanup = PersonalCleanup.NONE)
            assertTrue(TunnelState.finishPersonalFailure(token, finished))
            assertEquals(finished, TunnelState.status.value)
            assertFalse(TunnelState.finishPersonalFailure(token, pending))
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun terminalFailureCompletionCannotOverwriteExplicitStop() {
        try {
            val connected = personalConnected()
            val failed = TunnelStatus.Failed(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test"), personalCleanup = PersonalCleanup.RETRY)
            val token = assertNotNull(TunnelState.beginPersonalFailure(connected, failed))
            TunnelState.set(TunnelStatus.Stopping)
            assertFalse(TunnelState.finishPersonalFailure(token, failed))
            assertEquals(TunnelStatus.Stopping, TunnelState.status.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    @Test
    fun terminalFailureCannotOverwriteEqualReplacement() {
        try {
            val connected = personalConnected()
            val failed = TunnelStatus.Failed(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "test"), personalCleanup = PersonalCleanup.RETRY)
            val token = assertNotNull(TunnelState.beginPersonalFailure(connected, failed))
            TunnelState.set(failed.copy())
            assertFalse(TunnelState.finishPersonalFailure(token, failed.copy(personalCleanup = PersonalCleanup.NONE)))
            assertEquals(failed, TunnelState.status.value)
        } finally {
            TunnelState.set(TunnelStatus.Idle)
        }
    }

    private fun connected() = TunnelStatus.Connected(ProfileId("personal"), "DIRECT", 0)

    private fun personalConnected(): TunnelState.StatusSnapshot {
        TunnelState.set(TunnelStatus.Connecting(null))
        return assertNotNull(TunnelState.publishPersonalConnected(TunnelState.snapshot(), connected()))
    }

    private val sample = Traffic(1, 2, 3, 4)
}

/** Скорость по счётчикам ядра (D-40). */
class TrafficMeterTest {
    @Test
    fun speedIsDeltaOverTimeAndNewSessionRestarts() {
        val m = TrafficMeter()
        assertEquals(Traffic(100, 1000, 0, 0), m.sample(com.dpsmpx.dppass.engine.TrafficStats(100, 1000), 0))
        assertEquals(Traffic(600, 3000, 250, 1000), m.sample(com.dpsmpx.dppass.engine.TrafficStats(600, 3000), 2000))
        // Счётчики уменьшились — новая сессия ядра: скорость с нуля, а не отрицательная.
        assertEquals(Traffic(10, 20, 0, 0), m.sample(com.dpsmpx.dppass.engine.TrafficStats(10, 20), 3000))
        // Время не прошло — без деления на ноль.
        assertEquals(Traffic(10, 20, 0, 0), m.sample(com.dpsmpx.dppass.engine.TrafficStats(10, 20), 3000))
    }

    @Test
    fun averagedTrafficUsesMeasuredBytesAndResets() {
        val m = TrafficMeter(5_000)
        fun sample(up: Long, down: Long, time: Long) =
            m.sample(com.dpsmpx.dppass.engine.TrafficStats(up, down), time)
        sample(0, 0, 0)
        sample(1000, 2000, 1000)
        assertEquals(Traffic(1000, 6000, 500, 3000), sample(1000, 6000, 2000))
        m.reset()
        assertEquals(Traffic(10, 20, 0, 0), sample(10, 20, 3000))
    }

    @Test
    fun notificationUpdatesEveryTwoSecondsOnlyWithScreenOn() {
        val pace = NotificationPace()
        // Десять секунд с включённым экраном — пять обновлений, через раз: раз в 2 с.
        val on = (0 until 10).map { pace.tick(interactive = true) }
        assertEquals(listOf(true, false, true, false, true, false, true, false, true, false), on)
        assertEquals(2_000L, NotificationPace.TICK_MILLIS * NotificationPace.NOTIFY_EVERY)
        // Экран выключен — ни одного обновления, счёт стоит.
        assertTrue((0 until 5).none { pace.tick(interactive = false) })
        // Снова включён — тот же шаг, без залпа.
        assertEquals(listOf(true, false, true), (0 until 3).map { pace.tick(interactive = true) })
    }

    @Test
    fun trafficResetsWhenTunnelGoesAway() {
        TunnelState.set(TunnelStatus.Connected(ProfileId("a"), "A", 0))
        TunnelState.traffic(Traffic(1, 2, 3, 4))
        TunnelState.set(TunnelStatus.Idle)
        assertEquals(Traffic.ZERO, TunnelState.traffic.value)
    }
}

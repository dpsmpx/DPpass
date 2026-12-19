package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Logger
import com.dpsmpx.dppass.diagnostics.MemoryLogSink
import com.dpsmpx.dppass.network.NetworkProbeEpoch
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** D-218. Опрос сети, паузы и ход подключения без Android и реального ожидания. */
class ServiceRecoveryTest {
    private val epoch = NetworkProbeEpoch()
    private val lock = Mutex()
    private val sink = MemoryLogSink()
    private val connected = TunnelStatus.Connected(ProfileId("test"), "test", 0)
    private fun failed(n: Int) = TunnelStatus.Failed(Diagnostic.error(DiagCode.ENDPOINT_UNREACHABLE, "failure-$n"), trafficBlocked = true)

    private var status: TunnelStatus = failed(0)
    private var now = 0L
    private var handle: Long? = 7L
    private var missingOnce = false
    private val attempts = mutableListOf<Long>()
    private val notices = mutableListOf<String>()
    private val clears = mutableListOf<Long>()
    private var onPause: (Long) -> Unit = {}
    private var onNotice: () -> Unit = {}
    private var onRead: () -> Unit = {}
    private var onRestart: (Int) -> TunnelStatus = { n -> if (n <= 5) failed(n) else connected }

    private suspend fun recover(settle: Boolean = true) {
        ServiceRecovery(
            epoch,
            {
                onRead()
                if (missingOnce) {
                    missingOnce = false
                    null
                } else {
                    handle
                }
            },
            TunnelRestarts(lock),
            { status },
            Logger("test", sink, { now }),
            clear = { clears += now },
            offer = { notices += it.message; onNotice() },
        ) { last ->
            assertTrue(last())
            attempts += now
            status = onRestart(attempts.size)
            true
        }.run(settle) { ms ->
            now += ms
            check(now < 400_000)
            onPause(now)
        }
    }

    @Test
    fun stableRouteKeepsScheduleAndNotifiesOnce() = runBlocking {
        recover()
        assertEquals(listOf(3000L, 8000L, 18000L, 38000L, 78000L, 138000L), attempts)
        assertEquals(listOf("failure-3"), notices)
        assertEquals(listOf(138000L), clears)
    }

    @Test
    fun newRouteDuringPauseRequiresThreeFreshFailures() = runBlocking {
        onPause = { if (it >= 18000) handle = 8L }
        recover()
        assertEquals(listOf("failure-5"), notices)
        assertEquals(listOf(3000L, 8000L, 21000L, 26000L, 36000L, 56000L), attempts)
    }

    @Test
    fun returningHandleAfterCallbackCannotFinishPreviousStreak() = runBlocking {
        onRestart = { n ->
            if (n == 3) epoch.changed()
            if (n <= 5) failed(n) else connected
        }
        recover()
        assertTrue(notices.isEmpty())
        assertEquals(listOf(3000L, 8000L, 18000L, 21000L, 26000L, 36000L), attempts)
    }

    @Test
    fun changeBetweenAttemptsClearsOldNoticeAndStartsNewSeries() = runBlocking {
        onNotice = { if (notices.size == 1) handle = 8L }
        onRestart = { n -> if (n <= 6) failed(n) else connected }
        recover()
        assertEquals(listOf(18000L, 56000L), clears)
        assertEquals(listOf("failure-3", "failure-6"), notices)
        assertEquals(21000L, attempts[3])
    }

    @Test
    fun briefAbsenceWhileWaitingForLockDoesNotTerminateRecovery() = runBlocking {
        onRestart = { connected }
        lock.lock()
        val job = launch(start = CoroutineStart.UNDISPATCHED) { recover() }
        missingOnce = true
        lock.unlock()
        job.join()
        assertEquals(listOf(6000L), attempts)
        assertEquals(listOf(6000L), clears)
    }

    @Test
    fun outageWithSameHandleDuringPauseResetsCount() = runBlocking {
        onPause = { if (it == 18000L) missingOnce = true }
        recover()
        assertEquals(listOf("failure-5"), notices)
        assertEquals(21000L, attempts[2])
    }

    @Test
    fun cancellationDuringFinalNetworkReadCannotPublishSuccess() = runBlocking {
        onRestart = { connected }
        launch {
            val context = currentCoroutineContext()
            onRead = { if (attempts.isNotEmpty()) context.cancel() }
            recover()
        }.join()
        assertTrue(clears.isEmpty())
        assertTrue(sink.snapshot().none { it.event == "recovery_done" })
    }

    @Test
    fun stopWhileConnectingPreventsFurtherAttempts() = runBlocking {
        onRestart = { TunnelStatus.Connecting(null) }
        onPause = { if (attempts.isNotEmpty()) status = TunnelStatus.Idle }
        recover(settle = false)
        assertEquals(listOf(5000L), attempts)
        assertTrue(notices.isEmpty() && clears.isEmpty())
    }

    @Test
    fun originalConnectionFailureUsesNormalBackoffWithoutSettling() = runBlocking {
        recover(settle = false)
        assertEquals(listOf(5000L, 15000L, 35000L, 75000L, 135000L, 195000L), attempts)
        assertEquals(listOf("failure-3"), notices)
    }

    @Test
    fun routeChangeDuringMinuteBackoffDoesNotWaitForOldDeadline() = runBlocking {
        onPause = { if (it >= 80000L) handle = 9L }
        recover()
        assertEquals(83000L, attempts.last())
        assertEquals(listOf(80000L, 83000L), clears)
    }

    @Test
    fun stoppedWhileQueuedCannotStartAnotherTunnel() = runBlocking {
        lock.lock()
        val job = launch(start = CoroutineStart.UNDISPATCHED) { recover() }
        status = TunnelStatus.Idle
        lock.unlock()
        job.join()
        assertTrue(attempts.isEmpty())
        assertTrue(notices.isEmpty() && clears.isEmpty())
    }

    @Test
    fun failedCleanupDoesNotAuthorizeRecovery() = runBlocking {
        status = TunnelStatus.Failed(failed(0).reason, xrayCleanupPending = true)
        recover(settle = false)
        assertTrue(attempts.isEmpty())
    }

    @Test
    fun networkReturnsAfterSeveralPollsAndSettlesBeforeFirstAttempt() = runBlocking {
        handle = null
        onPause = { if (it >= 6000L) handle = 7L }
        onRestart = { connected }
        recover(settle = false)
        assertEquals(listOf(9000L), attempts)
        assertEquals(1, sink.snapshot().count { it.event == "recovery_waiting_network" })
    }
}

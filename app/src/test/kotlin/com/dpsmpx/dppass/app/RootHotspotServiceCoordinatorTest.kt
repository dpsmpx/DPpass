package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.Callable
import java.util.concurrent.Delayed
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

class RootHotspotServiceCoordinatorTest {
    private class Timer(val task: Runnable) : ScheduledFuture<Unit> {
        private var cancelled = false
        override fun cancel(mayInterruptIfRunning: Boolean): Boolean {
            check(!mayInterruptIfRunning)
            cancelled = true
            return true
        }
        override fun isCancelled() = cancelled
        override fun isDone() = cancelled
        override fun get(): Unit = error("not used")
        override fun get(timeout: Long, unit: TimeUnit): Unit = error("not used")
        override fun getDelay(unit: TimeUnit): Long = 0
        override fun compareTo(other: Delayed): Int = 0
    }

    private class Worker : AbstractExecutorService(), ScheduledExecutorService {
        val commands = mutableListOf<Runnable>()
        val timers = mutableListOf<Timer>()
        var rejectCommands = false
        var rejectTimers = false
        override fun execute(command: Runnable) {
            if (rejectCommands) throw RejectedExecutionException()
            commands.add(command)
        }
        override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): ScheduledFuture<*> {
            if (rejectTimers) throw RejectedExecutionException()
            return Timer(command).also { timers.add(it) }
        }
        override fun <V> schedule(callable: Callable<V>, delay: Long, unit: TimeUnit): ScheduledFuture<V> = error("unused")
        override fun scheduleAtFixedRate(command: Runnable, initialDelay: Long, period: Long, unit: TimeUnit): ScheduledFuture<*> = error("unused")
        override fun scheduleWithFixedDelay(command: Runnable, initialDelay: Long, delay: Long, unit: TimeUnit): ScheduledFuture<*> = error("unused")
        override fun shutdown() = Unit
        override fun shutdownNow(): MutableList<Runnable> = mutableListOf()
        override fun isShutdown() = false
        override fun isTerminated() = false
        override fun awaitTermination(timeout: Long, unit: TimeUnit) = false
        fun next() = commands.removeAt(0).run()
    }

    private class Runtime(private val request: RootHotspotLifecycle.Request) : RootHotspotServiceOwner.Runtime {
        var state = RootHotspotLifecycle.State.IDLE
        var healthy = true
        var stopOk = true
        var starts = 0
        var stops = 0
        var duringStart: () -> Unit = {}
        override fun start(): RootHotspotLifecycle.StartResult {
            starts++
            duringStart()
            state = RootHotspotLifecycle.State.READY
            return RootHotspotLifecycle.StartResult.READY
        }
        override fun stop(): RootHotspotLifecycle.StopResult {
            stops++
            state = if (stopOk) RootHotspotLifecycle.State.IDLE else RootHotspotLifecycle.State.CLEANUP_PENDING
            return if (stopOk) RootHotspotLifecycle.StopResult.STOPPED else RootHotspotLifecycle.StopResult.CLEANUP_PENDING
        }
        override fun snapshot() = RootHotspotLifecycle.Snapshot(
            state,
            if (state == RootHotspotLifecycle.State.READY) RootHotspotAdmission.Session(request.generation, 12, request.mode) else null,
        )
        override fun verifyReady() = healthy
    }

    private class Fixture(admission: () -> AutoCloseable? = { AutoCloseable {} }) {
        val owner = RootHotspotServiceOwner()
        val worker = Worker()
        val statuses = mutableListOf<RootHotspotServiceOwner.Snapshot>()
        lateinit var runtime: Runtime
        val host = RootHotspotServiceCoordinator(owner, worker, { statuses.add(it) }, admission = admission)
        fun start() = host.start(RootHotspotAdmission.Mode.VPN) { Runtime(it).also { runtime = it } }
        fun request() = checkNotNull(host.snapshot().request)
    }

    @Test fun explicitStartIsQueuedOnceAndArmsHealthBeforeReadyReport() {
        val f = Fixture()
        assertTrue(f.start())
        assertFalse(f.start())
        assertEquals(RootHotspotServiceOwner.State.IDLE, f.host.snapshot().state)
        f.worker.next()
        assertEquals(1, f.runtime.starts)
        assertEquals(RootHotspotServiceOwner.State.STARTING, f.statuses.first().state)
        assertEquals(1, f.worker.timers.size)
        assertEquals(RootHotspotServiceOwner.State.READY, f.statuses.last().state)
        assertFalse(f.start())
    }

    @Test fun completionRunsAfterRefusedStartWithoutPublishingReady() {
        val f = Fixture()
        var completed = false
        assertTrue(
            f.host.start(RootHotspotAdmission.Mode.VPN, completed = {
                assertEquals(RootHotspotServiceOwner.State.IDLE, f.host.snapshot().state)
                completed = true
            }) { RootHotspotUnstartedRuntime },
        )
        assertFalse(completed)
        f.worker.next()
        assertTrue(completed)
        assertTrue(f.statuses.none { it.state == RootHotspotServiceOwner.State.READY })
        assertTrue(f.worker.timers.isEmpty())
    }

    @Test fun queuedStartCannotCrossAnInterveningOwnerGeneration() {
        val f = Fixture()
        var completed = false
        assertTrue(
            f.host.startAtEpoch(RootHotspotAdmission.Mode.VPN, 0, { completed = true }) {
                error("stale factory")
            },
        )
        assertEquals(
            RootHotspotServiceOwner.Result.REFUSED,
            f.owner.start(RootHotspotAdmission.Mode.VPN) { RootHotspotUnstartedRuntime },
        )
        assertEquals(1L, f.owner.idleEpoch())
        f.worker.next()
        assertTrue(completed)
        assertTrue(f.worker.timers.isEmpty())
        assertFalse(f.host.startAtEpoch(RootHotspotAdmission.Mode.VPN, 0, {}) { error("stale epoch") })
        assertTrue(f.start())
        f.worker.next()
        assertEquals(1, f.runtime.starts)
    }

    @Test fun schedulerFailureNeverPublishesReady() {
        val f = Fixture()
        f.worker.rejectTimers = true
        assertTrue(f.start())
        f.worker.next()
        assertEquals(1, f.runtime.stops)
        assertTrue(f.statuses.none { it.state == RootHotspotServiceOwner.State.READY })
        assertEquals(RootHotspotServiceOwner.State.IDLE, f.host.snapshot().state)
    }

    @Test fun rejectedStartLeavesNoReservationAndCanBeRetried() {
        val f = Fixture()
        f.worker.rejectCommands = true
        assertFalse(f.start())
        assertEquals(RootHotspotServiceOwner.State.IDLE, f.host.snapshot().state)
        f.worker.rejectCommands = false
        assertTrue(f.start())
        f.worker.next()
        assertEquals(1, f.runtime.starts)
    }

    @Test fun duplicateStopQueuesOneCommandAndCancelsTimer() {
        val f = Fixture()
        f.start()
        f.worker.next()
        val request = f.request()
        assertTrue(f.host.stop(request))
        assertTrue(f.host.stop(request))
        assertEquals(1, f.worker.commands.size)
        f.worker.next()
        assertEquals(1, f.runtime.stops)
        assertTrue(f.statuses.any { it.state == RootHotspotServiceOwner.State.STOPPING && it.request == request })
        assertTrue(f.worker.timers.single().isCancelled)
        f.worker.timers.single().task.run()
        assertEquals(RootHotspotServiceOwner.State.IDLE, f.host.snapshot().state)
    }

    @Test fun staleStopCannotAffectReplacement() {
        val f = Fixture()
        f.start()
        f.worker.next()
        val first = f.request()
        f.host.stop(first)
        f.worker.next()
        f.start()
        f.worker.next()
        assertFalse(f.host.stop(first))
        assertEquals(0, f.runtime.stops)
        assertEquals(RootHotspotServiceOwner.State.READY, f.host.snapshot().state)
    }

    @Test fun callbackDuringStartCancelsBeforeReadyAndNoTimerIsArmed() {
        val f = Fixture()
        assertTrue(
            f.host.start(RootHotspotAdmission.Mode.VPN) { request ->
                Runtime(request).also { r ->
                    f.runtime = r
                    r.duringStart = { assertTrue(f.host.stop(request)) }
                }
            },
        )
        f.worker.next()
        assertEquals(1, f.runtime.stops)
        assertTrue(f.worker.timers.isEmpty())
        assertEquals(RootHotspotServiceOwner.State.IDLE, f.host.snapshot().state)
    }

    @Test fun negativeHealthReportsStoppedAndNeverRestarts() {
        val f = Fixture()
        f.start()
        f.worker.next()
        f.runtime.healthy = false
        f.worker.timers.single().task.run()
        assertEquals(1, f.runtime.stops)
        assertEquals(1, f.worker.timers.size)
        assertTrue(f.worker.commands.isEmpty())
        assertEquals(RootHotspotServiceOwner.State.IDLE, f.statuses.last().state)
    }

    @Test fun failedCleanupRemainsVisibleAndRetryUsesSameOwner() {
        val f = Fixture()
        f.start()
        f.worker.next()
        val request = f.request()
        f.runtime.stopOk = false
        f.host.stop(request)
        f.worker.next()
        assertEquals(RootHotspotServiceOwner.State.CLEANUP_PENDING, f.statuses.last().state)
        assertEquals(request, f.statuses.last().request)
        assertFalse(f.start())
        f.runtime.stopOk = true
        f.host.stop(request)
        f.worker.next()
        assertEquals(2, f.runtime.stops)
        assertEquals(RootHotspotServiceOwner.State.IDLE, f.statuses.last().state)
    }

    @Test fun tunnelStartingBeforeQueuedHotspotRefusesBeforeFactory() {
        val gate = StorageRecoveryGate()
        val f = Fixture { gate.acquireRootHotspot(TunnelStatus.Idle) }
        assertTrue(f.start())
        assertTrue(gate.acquireTunnel())
        f.worker.next()
        assertEquals(RootHotspotServiceOwner.State.IDLE, f.host.snapshot().state)
        assertTrue(f.statuses.none { it.state == RootHotspotServiceOwner.State.STARTING })
        assertTrue(f.worker.timers.isEmpty())
        gate.releaseTunnel()
        assertTrue(f.start())
        f.worker.next()
        assertEquals(1, f.runtime.starts)
        assertFalse(gate.acquireTunnel())
        assertTrue(f.host.stop(f.request()))
        f.worker.next()
        assertTrue(gate.acquireTunnel())
        gate.releaseTunnel()
    }

    @Test fun pendingCleanupKeepsProcessPermitUntilPositiveRetirement() {
        val gate = StorageRecoveryGate()
        val f = Fixture { gate.acquireRootHotspot(TunnelStatus.Idle) }
        assertTrue(f.start())
        f.worker.next()
        assertFalse(gate.acquireTunnel())
        val request = f.request()
        f.runtime.stopOk = false
        assertTrue(f.host.stop(request))
        f.worker.next()
        assertEquals(RootHotspotServiceOwner.State.CLEANUP_PENDING, f.host.snapshot().state)
        assertFalse(gate.acquireTunnel())
        assertFalse(gate.begin(TunnelStatus.Idle))
        f.runtime.stopOk = true
        assertTrue(f.host.stop(request))
        f.worker.next()
        assertTrue(gate.acquireTunnel())
        gate.releaseTunnel()
    }

    @Test fun sideEffectFreeRefusalReleasesPermitWithoutTimer() {
        val gate = StorageRecoveryGate()
        val f = Fixture { gate.acquireRootHotspot(TunnelStatus.Idle) }
        assertTrue(f.host.start(RootHotspotAdmission.Mode.VPN) { RootHotspotUnstartedRuntime })
        f.worker.next()
        assertTrue(f.worker.timers.isEmpty())
        assertTrue(gate.acquireTunnel())
        gate.releaseTunnel()
    }

    @Test fun rejectedStopRetainsExactOwnerForRetry() {
        val f = Fixture()
        f.start()
        f.worker.next()
        val request = f.request()
        f.worker.rejectCommands = true
        assertFalse(f.host.stop(request))
        assertEquals(request, f.host.snapshot().request)
        f.worker.rejectCommands = false
        assertTrue(f.host.stop(request))
        f.worker.next()
        assertEquals(1, f.runtime.stops)
    }
}

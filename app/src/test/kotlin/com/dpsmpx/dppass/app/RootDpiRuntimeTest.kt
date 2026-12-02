package com.dpsmpx.dppass.app

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RootDpiRuntimeTest {
    private class Fake(
        private val duringStart: suspend () -> Unit = {},
        private val startResult: Result<Unit> = Result.success(Unit),
        var stopResult: Result<Unit> = Result.success(Unit),
        private val stopException: Throwable? = null,
    ) : RootDpiRuntime {
        var stops = 0
        var starts = 0
        override suspend fun start(): Result<Unit> {
            starts++
            duringStart()
            return startResult
        }
        override suspend fun stop(): Result<Unit> {
            stops++
            stopException?.let { throw it }
            return stopResult
        }
        override suspend fun alive() = true
    }

    @Test fun selectedRuntimeReceivesOnlyItsOwnFreshAdmission() = runBlocking {
        val kind = RootDpiPreflight.Kind.PACKET
        var report = RootCapabilitySurvey.Report(true, false, true, true, true, false)
        val launched = mutableListOf<RootDpiPreflight.Admission>()
        val driver = object : AdmittedRootDpiRuntime(kind, { report }) {
            override fun launch(admission: RootDpiPreflight.Admission) {
                launched += admission
            }

            override suspend fun stop(): Result<Unit> = Result.success(Unit)
            override suspend fun alive(): Boolean = true
        }
        val handle = RootRuntimeCoordinator().bind(driver)
        assertTrue(handle.start().isFailure)
        assertTrue(launched.isEmpty())
        report = report.copy(netRaw = true)
        assertTrue(handle.start().isSuccess)
        assertEquals(listOf(RootDpiPreflight.Admission(kind, false)), launched)
        assertTrue(handle.stop().isSuccess)
    }

    @Test fun abandonedOwnerCanBeRecoveredAfterFailedStop() = runBlocking {
        val coordinator = RootRuntimeCoordinator()
        val first = Fake(stopResult = Result.failure(IllegalStateException("cleanup failed")))
        val second = Fake()
        val a = coordinator.bind(first)
        val b = coordinator.bind(second)
        assertTrue(a.start().isSuccess)
        assertTrue(a.stop().isFailure)
        a.abandon()
        assertTrue(coordinator.retryAbandonedCleanup().isFailure)
        assertTrue(b.start().isFailure)
        first.stopResult = Result.success(Unit)
        assertTrue(coordinator.retryAbandonedCleanup().isSuccess)
        assertEquals(3, first.stops)
        assertTrue(b.start().isSuccess)
        a.abandon()
        assertTrue(coordinator.retryAbandonedCleanup().isSuccess)
        assertTrue(b.alive())
        assertEquals(0, second.stops)
        assertTrue(b.stop().isSuccess)
    }

    @Test fun recoveryNeverStopsActiveOwner() = runBlocking {
        val coordinator = RootRuntimeCoordinator()
        val runtime = Fake()
        val handle = coordinator.bind(runtime)
        assertTrue(coordinator.retryAbandonedCleanup().isSuccess)
        assertTrue(handle.start().isSuccess)
        assertTrue(coordinator.retryAbandonedCleanup().isSuccess)
        assertTrue(handle.alive())
        assertEquals(0, runtime.stops)
        assertTrue(handle.stop().isSuccess)
    }

    @Test fun connectionPreparationRejectsActiveOwnerWithoutStoppingIt() = runBlocking {
        val coordinator = RootRuntimeCoordinator()
        val runtime = Fake()
        val handle = coordinator.bind(runtime)
        assertTrue(coordinator.prepareForConnection().isSuccess)
        assertTrue(handle.start().isSuccess)
        assertTrue(coordinator.prepareForConnection().isFailure)
        assertEquals(0, runtime.stops)
        assertTrue(handle.alive())
        assertTrue(handle.stop().isSuccess)
        assertTrue(coordinator.prepareForConnection().isSuccess)
    }

    @Test fun connectionPreparationRequiresSuccessfulAbandonedCleanup() = runBlocking {
        val coordinator = RootRuntimeCoordinator()
        val runtime = Fake(stopResult = Result.failure(IllegalStateException("cleanup failed")))
        val handle = coordinator.bind(runtime)
        assertTrue(handle.start().isSuccess)
        handle.abandon()
        assertTrue(coordinator.prepareForConnection().isFailure)
        assertEquals(1, runtime.stops)
        runtime.stopResult = Result.success(Unit)
        assertTrue(coordinator.prepareForConnection().isSuccess)
        assertEquals(2, runtime.stops)
        assertTrue(coordinator.prepareForConnection().isSuccess)
        assertEquals(2, runtime.stops)
    }

    @Test fun coordinatorRejectsAnotherOwnerAndIgnoresObsoleteStop() = runBlocking {
        val coordinator = RootRuntimeCoordinator()
        val first = Fake()
        val second = Fake()
        val a = coordinator.bind(first)
        val b = coordinator.bind(second)
        assertTrue(a.start().isSuccess)
        assertTrue(b.start().isFailure)
        assertEquals(0, second.starts)
        assertTrue(a.stop().isSuccess)
        assertTrue(b.start().isSuccess)
        assertTrue(a.stop().isSuccess)
        assertTrue(!a.alive())
        assertTrue(b.alive())
        assertEquals(1, first.stops)
        assertEquals(0, second.stops)
        assertTrue(b.stop().isSuccess)
    }

    @Test fun coordinatorRetainsOwnerAfterFailedCleanup() = runBlocking {
        val coordinator = RootRuntimeCoordinator()
        val first = Fake(stopResult = Result.failure(IllegalStateException("cleanup failed")))
        val second = Fake()
        val a = coordinator.bind(first)
        val b = coordinator.bind(second)
        assertTrue(a.start().isSuccess)
        assertTrue(a.stop().isFailure)
        assertTrue(b.start().isFailure)
        assertTrue(b.stop().isSuccess)
        assertEquals(0, second.starts)
        assertEquals(0, second.stops)
        assertEquals(1, first.stops)
    }

    @Test fun initialCleanupFailurePreventsLaunchAndPreservesCause() {
        val cleanup = IllegalStateException("initial cleanup failed")
        var launches = 0
        val result = runCatching {
            rootPrepareCleanup { throw cleanup }
            rootLaunchWithRollback({ launches++ }, {})
        }
        val error = result.exceptionOrNull()
        assertTrue(error is RootInitialCleanupFailure)
        assertTrue(error?.cause === cleanup)
        assertEquals(0, launches)
    }

    @Test fun coordinatorRetainsInitialCleanupFailureForExplicitRetry() = runBlocking {
        val coordinator = RootRuntimeCoordinator()
        val first = Fake(
            startResult = Result.failure(
                RootInitialCleanupFailure(
                    IllegalStateException("cleanup failed"),
                ),
            ),
        )
        val second = Fake()
        val a = coordinator.bind(first)
        val b = coordinator.bind(second)
        var retained = false
        val result = a.startAndAccept({ throw AssertionError("unexpected acceptance") }, {
            assertTrue(it is RootInitialCleanupFailure)
            retained = true
        })
        assertTrue(result?.isFailure == true)
        assertTrue(retained)
        assertEquals(0, first.stops)
        assertTrue(b.start().isFailure)
        assertEquals(0, second.starts)
        assertTrue(a.stop().isSuccess)
        assertTrue(b.start().isSuccess)
        assertTrue(b.stop().isSuccess)
    }

    @Test fun coordinatorRetainsOwnerForIncompleteStartupCompensation() = runBlocking {
        val coordinator = RootRuntimeCoordinator()
        val failure = RootStartupCleanupFailure(
            IllegalStateException("start failed"), IllegalStateException("cleanup failed"),
        )
        val first = Fake(startResult = Result.failure(failure))
        val second = Fake()
        val a = coordinator.bind(first)
        val b = coordinator.bind(second)
        assertTrue(a.start().isFailure)
        assertTrue(b.start().isFailure)
        assertEquals(0, second.starts)
        assertTrue(a.stop().isSuccess)
        assertTrue(b.start().isSuccess)
        assertTrue(b.stop().isSuccess)
    }

    @Test fun coordinatorSerializesConcurrentStarts() = runBlocking {
        val coordinator = RootRuntimeCoordinator()
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val first = Fake(duringStart = { entered.complete(Unit); release.await() })
        val second = Fake()
        val a = coordinator.bind(first)
        val b = coordinator.bind(second)
        val task = launch(start = CoroutineStart.UNDISPATCHED) {
            assertTrue(a.start().isSuccess)
        }
        entered.await()
        val contender = launch(start = CoroutineStart.UNDISPATCHED) {
            assertTrue(b.start().isFailure)
        }
        assertTrue(!contender.isCompleted)
        release.complete(Unit)
        task.join()
        contender.join()
        assertEquals(0, second.starts)
        assertTrue(a.stop().isSuccess)
    }

    @Test fun cleanupSuccessAndReturnedFailureRemainDistinguishable() = runBlocking {
        val good = Fake()
        val bad = Fake(stopResult = Result.failure(IllegalStateException("cleanup failed")))
        assertTrue(good.stopForCleanup().isSuccess)
        assertEquals("cleanup failed", bad.stopForCleanup().exceptionOrNull()?.message)
        assertEquals(1, good.stops)
        assertEquals(1, bad.stops)
    }

    @Test fun cleanupThrownFailureIsReturnedAndCanBeRetried() = runBlocking {
        val runtime = Fake(stopException = IllegalStateException("cleanup threw"))
        repeat(2) {
            assertEquals("cleanup threw", runtime.stopForCleanup().exceptionOrNull()?.message)
        }
        assertEquals(2, runtime.stops)
    }

    @Test fun successfulLaunchDoesNotRollBack() {
        var launches = 0
        var rollbacks = 0
        rootLaunchWithRollback({ launches++ }, { rollbacks++ })
        assertEquals(1, launches)
        assertEquals(0, rollbacks)
    }

    @Test fun failedLaunchPreservesErrorAfterSuccessfulRollback() {
        val startup = IllegalStateException("start failed")
        var rollbacks = 0
        val result = runCatching {
            rootLaunchWithRollback({ throw startup }, { rollbacks++ })
        }
        assertTrue(result.exceptionOrNull() === startup)
        assertEquals(1, rollbacks)
    }

    @Test fun failedLaunchReportsFailedRollbackWithoutLosingOriginalCause() {
        val startup = IllegalStateException("start failed")
        val cleanup = IllegalStateException("cleanup failed")
        val result = runCatching {
            rootLaunchWithRollback({ throw startup }, { throw cleanup })
        }
        val actual = result.exceptionOrNull()
        assertEquals("start failed; ROOT cleanup failed", actual?.message)
        assertTrue(actual?.cause === startup)
        assertEquals(listOf(cleanup), actual?.suppressed?.toList())
    }

    @Test fun startupWithIncompleteCleanupNotifiesOwnerWithoutDuplicateStop() = runBlocking {
        val failure = RootStartupCleanupFailure(
            IllegalStateException("start failed"), IllegalStateException("cleanup failed"),
        )
        val runtime = Fake(startResult = Result.failure(failure))
        var retained: RootDpiRuntime? = null
        val result = runtime.startAndAccept({ throw AssertionError("unexpected acceptance") }, {
            assertTrue(it is RootStartupCleanupFailure)
            retained = runtime
        })
        assertTrue(result?.isFailure == true)
        assertTrue(retained === runtime)
        assertEquals(0, runtime.stops)
    }

    @Test fun cancelledStartWithFailedRollbackNotifiesOwnerBeforeJoin() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val runtime = Fake(
            duringStart = { entered.complete(Unit); release.await() },
            stopResult = Result.failure(IllegalStateException("cleanup failed")),
        )
        var retained: RootDpiRuntime? = null
        val task = launch(start = CoroutineStart.UNDISPATCHED) {
            val owner = currentCoroutineContext().job
            runtime.startAndAccept({ !owner.isCancelled }, { retained = runtime })
        }
        entered.await()
        task.cancel()
        release.complete(Unit)
        task.join()
        assertTrue(task.isCancelled)
        assertTrue(retained === runtime)
        assertEquals(1, runtime.stops)
    }

    @Test fun declinedOwnershipRollsBackAfterSuccessfulStart() = runBlocking {
        val owner = Job()
        val runtime = Fake(duringStart = { owner.cancel() })
        val result = runtime.startAndAccept({ !owner.isCancelled }, { throw AssertionError(it) })
        assertNull(result)
        assertEquals(1, runtime.stops)
    }

    @Test fun acceptedOwnershipLeavesCleanupToOwner() = runBlocking {
        val runtime = Fake()
        val result = runtime.startAndAccept({ true }, { throw AssertionError(it) })
        assertTrue(result?.isSuccess == true)
        assertEquals(0, runtime.stops)
    }

    @Test fun startFailureDoesNotRegisterOrDuplicateAdapterRollback() = runBlocking {
        val runtime = Fake(startResult = Result.failure(IllegalStateException("start failed")))
        val result = runtime.startAndAccept({ throw AssertionError("unexpected acceptance") }, { throw AssertionError(it) })
        assertTrue(result?.isFailure == true)
        assertEquals(0, runtime.stops)
    }

    @Test fun realCancellationDuringSuspendedStartStillRollsBack() = runBlocking {
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val runtime = Fake(duringStart = {
            entered.complete(Unit)
            release.await()
        })
        val task = launch(start = CoroutineStart.UNDISPATCHED) {
            val owner = currentCoroutineContext().job
            runtime.startAndAccept({ !owner.isCancelled }, { throw AssertionError(it) })
        }
        entered.await()
        task.cancel()
        release.complete(Unit)
        task.join()
        assertTrue(task.isCancelled)
        assertEquals(1, runtime.stops)
    }

    @Test fun acceptanceExceptionStillRollsBack() = runBlocking {
        val runtime = Fake()
        val expected = IllegalStateException("accept failed")
        val result = runCatching {
            runtime.startAndAccept({ throw expected }, { throw AssertionError(it) })
        }
        val actual = result.exceptionOrNull()
        // Coroutine stack-trace recovery may copy the exception at a suspend boundary.
        assertEquals(expected.javaClass, actual?.javaClass)
        assertEquals(expected.message, actual?.message)
        assertEquals(1, runtime.stops)
    }

    @Test fun thrownRollbackExceptionIsReported() = runBlocking {
        val expected = IllegalStateException("stop threw")
        val runtime = Fake(stopException = expected)
        var error: Throwable? = null
        val result = runtime.startAndAccept({ false }, { error = it })
        assertNull(result)
        assertTrue(error === expected)
        assertEquals(1, runtime.stops)
    }

    @Test fun rollbackFailureIsReported() = runBlocking {
        val runtime = Fake(stopResult = Result.failure(IllegalStateException("cleanup failed")))
        var error: Throwable? = null
        val result = runtime.startAndAccept({ false }, { error = it })
        assertNull(result)
        assertNotNull(error)
        assertEquals(1, runtime.stops)
    }
}

package com.dpsmpx.dppass.app

import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.test.fail

class TunnelRestartsTest {
    @Test
    fun cancelledRecoveryInQueueCannotSuppressManualStart() = runBlocking {
        val lock = Mutex(locked = true)
        val requests = TunnelRestarts(lock)
        val recovery = async(start = CoroutineStart.UNDISPATCHED) {
            requests.recover({ true }) { fail("отменённое восстановление") }
        }
        recovery.cancelAndJoin()
        var started = false
        val command = requests.enqueue(this) { last -> started = last() }
        lock.unlock()
        command.join()
        assertTrue(started)
    }

    @Test
    fun networkIsCheckedAfterWaitingForLifecycle() = runBlocking {
        val lock = Mutex(locked = true)
        val requests = TunnelRestarts(lock)
        var same = true
        val recovery = async(start = CoroutineStart.UNDISPATCHED) {
            requests.recover({ same }) { fail("сеть сменилась за время ожидания") }
        }
        same = false
        lock.unlock()
        assertFalse(recovery.await())
    }

    @Test
    fun cancellationDuringNetworkReadPreventsRestart() = runBlocking {
        val requests = TunnelRestarts(Mutex())
        var started = false
        launch {
            requests.recover({
                cancel()
                true
            }) { started = true }
        }.join()
        assertFalse(started)
    }

    @Test
    fun commandDuringCleanupSupersedesRecovery() = runBlocking {
        val requests = TunnelRestarts(Mutex())
        val stopping = CompletableDeferred<Unit>()
        val finish = CompletableDeferred<Unit>()
        val started = mutableListOf<String>()
        val recovery = async {
            requests.recover({ true }) { last ->
                stopping.complete(Unit)
                finish.await()
                if (last()) started += "recovery"
            }
        }
        stopping.await()
        val manual = requests.enqueue(this) { last -> if (last()) started += "manual" }
        finish.complete(Unit)
        recovery.await()
        manual.join()
        assertEquals(listOf("manual"), started)
    }

    @Test
    fun preparationReservesQueueAndCancellationReleasesIt() = runBlocking {
        val requests = TunnelRestarts(Mutex())
        val preparing = CompletableDeferred<Unit>()
        val resume = CompletableDeferred<Unit>()
        val manual = requests.enqueue(this, prepare = {
            preparing.complete(Unit)
            resume.await()
        }) { fail("отменённый выбор сервера") }
        preparing.await()
        assertFalse(requests.recover({ true }) { fail("подготовка ещё идёт") })
        manual.cancelAndJoin()
        assertTrue(requests.recover({ true }) { last -> assertTrue(last()) })
    }

    @Test
    fun onlyLastCommandStartsAndCounterIsReleasedBeforeUnlock() = runBlocking {
        val requests = TunnelRestarts(Mutex())
        val starts = mutableListOf<Boolean>()
        val first = requests.enqueue(this) { starts += it() }
        val second = requests.enqueue(this) { starts += it() }
        first.join()
        second.join()
        assertEquals(listOf(false, true), starts)
        assertTrue(requests.recover({ true }) { last -> assertTrue(last()) })
    }
}

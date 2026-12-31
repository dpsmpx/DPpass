package com.dpsmpx.dppass.app

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * D-210. Команды учитываем с момента получения, включая подготовку.
 * Восстановление не занимает очередь команд, иначе отмена во время
 * ожидания lifecycle могла навсегда подавить запуск выбранного сервера.
 */
internal class TunnelRestarts(private val lifecycle: Mutex) {
    private val commands = AtomicInteger()

    fun enqueue(
        scope: CoroutineScope,
        prepare: suspend () -> Unit = {},
        restart: suspend (isLast: () -> Boolean) -> Unit,
    ): Job {
        commands.incrementAndGet()
        // Даже при отмене до первого исполнения команда обязана покинуть очередь.
        val released = AtomicBoolean()
        fun release() {
            if (released.compareAndSet(false, true)) commands.decrementAndGet()
        }
        return scope.launch {
            prepare()
            lifecycle.withLock {
                try {
                    restart { commands.get() == 1 }
                } finally {
                    // Следующий владелец замка должен видеть уже исправленный счётчик.
                    release()
                }
            }
        }.also { job -> job.invokeOnCompletion { release() } }
    }

    suspend fun recover(ready: () -> Boolean, restart: suspend (isLast: () -> Boolean) -> Unit): Boolean =
        lifecycle.withLock {
            currentCoroutineContext().ensureActive()
            if (commands.get() != 0 || !ready()) return@withLock false
            // Чтение системного маршрута в ready может пережить Stop или новую команду.
            currentCoroutineContext().ensureActive()
            if (commands.get() != 0) return@withLock false
            restart { commands.get() == 0 }
            true
        }
}

package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.network.NetworkChangeChecks
import kotlinx.coroutines.Job

/**
 * D-210. Регистрация колбэка живёт до остановки сессии, а срок проверки
 * и часовой бюджет — между переподключениями (D-67). Тот же handle после
 * потери сети или замены колбэка не даёт прав прежней проверке.
 */
internal class ServiceNetworkWatch<C : Any>(clock: Clock) {
    private val changes = NetworkChangeChecks(clock)
    private var callback: C? = null
    private var observed = false
    private var current: Long? = null
    private var pending: Check? = null
    private var task: Job? = null

    class Event(val changed: Boolean, val restored: Boolean, val newNetwork: Boolean, val check: Check?)

    class Check(private val watch: ServiceNetworkWatch<*>, val network: Long) {
        fun waitMillis(): Long? = synchronized(watch) {
            if (watch.pending === this) watch.changes.waitMillis(network) else null
        }

        /** Учитываем в лимите только старт в нужной сети. */
        fun tryStart(actual: Long?): Boolean = synchronized(watch) {
            watch.pending === this && network == actual && watch.changes.tryStart(network)
        }

        /** Только короткая запись результата. Сетевой обмен идёт вне замка. */
        fun publish(actual: Long?, write: () -> Unit): Boolean = synchronized(watch) {
            if (watch.pending !== this || network != actual) return false
            write()
            true
        }
    }

    @Synchronized
    fun attach(owner: C) {
        check(callback == null)
        callback = owner
    }

    @Synchronized
    fun owns(owner: C): Boolean = callback === owner

    @Synchronized
    fun registrationFailed(owner: C) {
        if (callback === owner) detach(keepSchedule = true)
    }

    @Synchronized
    fun detach(keepSchedule: Boolean): C? {
        val old = callback
        callback = null
        observed = false
        current = null
        cancelCheck()
        if (!keepSchedule) changes.forgetNetwork()
        return old
    }

    /** Проверка регистрации и применение события неделимы относительно detach. */
    @Synchronized
    fun update(owner: C, handle: Long?, apply: (Event) -> Job?) {
        if (callback !== owner || (observed && current == handle)) return
        val changed = observed
        val restored = observed && current == null && handle != null
        observed = true
        current = handle
        cancelCheck()
        val newNetwork = if (handle == null) {
            changes.onNetworkLost()
            false
        } else {
            changes.onNetwork(handle)
        }
        // После переподключения продолжаем оставшуюся паузу с новым владельцем.
        if (handle != null && changes.waitMillis(handle) != null) pending = Check(this, handle)
        task = apply(Event(changed, restored, newNetwork, pending))
    }

    private fun cancelCheck() {
        pending = null
        task?.cancel()
        task = null
    }
}

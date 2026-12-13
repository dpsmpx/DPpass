package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.desktop.SessionStatus.CleanupRequired
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.PersonalVpnCleanupEvidence
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

/**
 * Владение ресурсами Desktop (D-203). Обычные переходы выполняются под
 * замком сеанса. Отдельный замок защищает от параллельного выхода JVM.
 */
internal class DesktopSessionResources {
    private val lock = Mutex()

    @Volatile
    private var exiting = false

    @Volatile
    var session: EngineSession? = null
        private set

    @Volatile
    var tunnel: DesktopTunnel? = null
        private set

    @Volatile
    var problem: CleanupRequired? = null
        private set

    val occupied: Boolean get() = exiting || session != null || tunnel != null || problem != null

    /** При восстановлении новый TUN не открывается. Уже запущенное ядро нельзя потерять при отмене. */
    suspend fun accept(owner: EngineSession, pending: PendingTunnel): Boolean = withContext(NonCancellable) {
        lock.withLock {
            check(session == null && problem == null)
            session = owner
            pending.take()?.let {
                check(tunnel == null)
                tunnel = it
            }
            if (exiting) releaseForExit()
            !exiting
        }
    }

    /** Старт или ранняя остановка могли закончиться без передачи владельца вызывающему. */
    suspend fun finishAttempt(pending: PendingTunnel, uncertain: Boolean) = withContext(NonCancellable) {
        lock.withLock {
            if (uncertain && session == null && !exiting) {
                pending.take()?.let { tunnel = it }
                problem = CleanupRequired.RESTART_ENGINE
            } else {
                if (!confirmed { pending.closeUnclaimed() }) problem = CleanupRequired.RESTART_TUNNEL
            }
        }
    }

    suspend fun stopEngine(): Boolean = withContext(NonCancellable) {
        lock.withLock { stopOwner() }
    }

    private suspend fun stopOwner(): Boolean {
        if (problem?.restartRequired == true) return false
        val owner = session ?: return true
        val stopped = try {
            owner.stop()
            owner.state() == EngineState.STOPPED
        } catch (_: LinkageError) {
            problem = CleanupRequired.RESTART_ENGINE
            return false
        } catch (_: Exception) {
            false
        }
        if (!stopped) {
            problem = if ((owner as? PersonalVpnCleanupEvidence)?.requiresProcessRestart == true) {
                CleanupRequired.RESTART_ENGINE
            } else {
                CleanupRequired.RETRY_STOP
            }
            return false
        }
        session = null
        problem = null
        return true
    }

    suspend fun closeTunnel(): Boolean = withContext(NonCancellable) {
        lock.withLock {
            if (session != null || problem != null) return@withLock false
            releaseTunnel()
        }
    }

    private fun releaseTunnel(): Boolean {
        // Один вызов даже при исключении. Повторный close может затронуть уже другой fd.
        val handle = tunnel ?: return true
        tunnel = null
        if (confirmed { handle.close() }) return true
        problem = CleanupRequired.RESTART_TUNNEL
        return false
    }

    private inline fun confirmed(action: () -> Unit): Boolean = try {
        action()
        true
    } catch (_: Exception) {
        false
    } catch (_: LinkageError) {
        false
    }

    /** Только при завершении JVM. Правила ОС не должны пережить процесс. */
    suspend fun shutdown() = lock.withLock {
        exiting = true
        releaseForExit()
    }

    private suspend fun releaseForExit() {
        try {
            stopOwner()
        } finally {
            releaseTunnel()
        }
    }
}

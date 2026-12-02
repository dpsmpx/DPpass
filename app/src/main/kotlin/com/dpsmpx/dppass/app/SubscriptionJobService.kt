package com.dpsmpx.dppass.app

import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import com.dpsmpx.dppass.app.ui.MainThread
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Safe
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Автообновление подписок (D-39). `JobScheduler` будит раз в час при
 * сети; пора ли обновлять — решает ядро (`SubscriptionService.refreshDue`,
 * `UpdateSchedule`). Обновляется только применённая подписка.
 *
 * Туннель поднят: новые серверы активированы (D-07), переподключение —
 * только если подключённого сервера больше нет или он изменился. После
 * обновления — напоминание о конце подписки (D-76): срок мог смениться.
 */
class SubscriptionJobService : JobService() {
    private val scope = CoroutineScope(SupervisorJob() + MainThread)
    private val ownership = SubscriptionJobOwnership()
    private var running: Job? = null

    override fun onStartJob(params: JobParameters): Boolean {
        if (AppGraph.storageRecovery.blocked()) return false
        val token = ownership.begin(params.jobId)
        running?.cancel()
        running = scope.launch {
            try {
                val (core, run) = withContext(Dispatchers.IO) {
                    val graph = AppGraph.graph(this@SubscriptionJobService)
                    val core = graph.core
                    if (core.activation.state.activeConfig == null) core.restore()
                    ensureActive()
                    val result = core.subscriptions.refreshDue(graph.fetcher, graph.appVersion)
                    ensureActive()
                    val value = when (result) {
                        null -> null
                        is Outcome.Failure -> {
                            result.errors.forEach(core.log::diagnostic)
                            null
                        }
                        is Outcome.Success -> result.value.also {
                            core.log.info(
                                "subscription_auto_update", "applied" to it.applied,
                                "update" to Safe(it.update::class.simpleName ?: "?"),
                            )
                        }
                    }
                    // A returned refresh outcome may have changed the expiry.
                    syncSubscriptionExpiry(
                        sync = { ExpiryAlarms.sync(this@SubscriptionJobService, core) },
                        onFailure = { core.log.warning("subscription_expiry_sync_failed") },
                    )
                    core to value
                }
                ensureActive()
                val snapshot = TunnelState.snapshot()
                val prefs = AppPrefs(this@SubscriptionJobService)
                val connected = (snapshot.status as? TunnelStatus.Connected)?.profileId
                val after = run?.after
                // A local executor or relay is not a subscription session.
                // Require membership in the previous applied configuration.
                if (run != null && connected != null &&
                    after != null && after === core.activation.state.activeConfig &&
                    run.before?.profile(connected) != null &&
                    SubscriptionReconnectGuard.eligible(snapshot, prefs.zapret2Backend, prefs.selectedRelay != null) &&
                    run.needsReconnect(connected)
                ) {
                    DPpassVpnService.reconnectAfterSubscriptionUpdate(this@SubscriptionJobService, snapshot.revision, after)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                DeviceLog.log.warning("subscription_auto_update_failed")
            } finally {
                // onStopJob/onDestroy already terminate scheduler ownership.
                // A late completion must not finish a replacement run.
                if (ownership.finish(token)) {
                    running = null
                    jobFinished(params, false)
                }
            }
        }
        return true
    }

    override fun onStopJob(params: JobParameters): Boolean {
        if (ownership.stop(params.jobId)) {
            running?.cancel()
            running = null
        }
        return false
    }

    override fun onDestroy() {
        ownership.clear()
        running = null
        scope.cancel()
        super.onDestroy()
    }

    companion object {
        private const val JOB_ID = 1001
        private const val PERIOD_MILLIS = 60 * 60_000L

        /** Раз в час при сети; ставится при каждом запуске процесса (задача не переживает перезагрузку, D-39). */
        fun schedule(context: Context) {
            val js = context.getSystemService(JobScheduler::class.java) ?: return
            if (js.getPendingJob(JOB_ID) != null) return
            val info = JobInfo.Builder(JOB_ID, ComponentName(context, SubscriptionJobService::class.java))
                .setPeriodic(PERIOD_MILLIS)
                .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
                .setPersisted(false)
                .build()
            js.schedule(info)
        }
    }
}

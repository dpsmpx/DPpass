package com.dpsmpx.dppass.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.SystemClock
import com.dpsmpx.dppass.R
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/**
 * D-120 debug-only service boundary. No default factory, boot restoration,
 * persisted command or external binding. The production component is disabled.
 * Notification is established before a worker can touch network resources.
 */
internal class RootHotspotAndroidService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var lease: RootHotspotServiceLease? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (lease != null) return START_NOT_STICKY
        if (!debuggable(this)) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        // Even a missing/expired ticket may arrive via startForegroundService.
        try {
            val notice = notification()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTIFICATION_ID, notice, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTIFICATION_ID, notice)
            }
        } catch (_: Exception) {
            intent?.getStringExtra(EXTRA_TICKET)?.let(tickets::revoke)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val acceptedTicket = tickets.take(intent?.getStringExtra(EXTRA_TICKET), currentFence())
        if (acceptedTicket == null) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val owned = RootHotspotServiceLease()
        lease = owned
        scope.launch {
            RootHotspotProcessHost.status.collect {
                val request = owned.current()
                if (lease === owned && request != null &&
                    RootHotspotProcessHost.snapshot().request != request
                ) {
                    stopSelf()
                }
            }
        }
        val accepted = RootHotspotProcessHost.coordinator.startAtEpoch(
            acceptedTicket.command.mode,
            expectedIdleEpoch = acceptedTicket.fence.ownerEpoch,
            completed = {
                scope.launch {
                    if (lease === owned && (
                            owned.current() == null ||
                                RootHotspotProcessHost.snapshot().request != owned.current()
                            )
                    ) {
                        stopSelf()
                    }
                }
            },
        ) { request ->
            if (!owned.bind(request) || !acceptedTicket.current(TunnelState.snapshot(), SystemClock.elapsedRealtime())) {
                RootHotspotUnstartedRuntime
            } else {
                val runtime = acceptedTicket.command.factory(request)
                // The factory is side-effect-free. Recheck after construction,
                // immediately before the first runtime operation.
                object : RootHotspotServiceOwner.Runtime by runtime {
                    override fun start(): RootHotspotLifecycle.StartResult =
                        if (acceptedTicket.current(TunnelState.snapshot(), SystemClock.elapsedRealtime())) {
                            runtime.start()
                        } else {
                            RootHotspotLifecycle.StartResult.REFUSED
                        }
                    override fun verifyReady(): Boolean =
                        TunnelState.snapshot() == acceptedTicket.fence.tunnel && runtime.verifyReady()
                }
            }
        }
        if (!accepted) stopSelf(startId)
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        // Never block the Android callback. The retained owner survives
        // service destruction, including uncertain cleanup.
        val request = lease?.close()
        lease = null
        scope.cancel()
        if (request != null) RootHotspotProcessHost.coordinator.stop(request)
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private fun notification(): Notification {
        val manager = getSystemService(NotificationManager::class.java)
        manager.createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.root_share_title), NotificationManager.IMPORTANCE_LOW),
        )
        val open = PendingIntent.getActivity(
            this, 120,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle(getString(R.string.root_share_title))
            .setContentText(getString(R.string.root_share_experiment_notice))
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .setContentIntent(open)
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .build()
    }

    companion object {
        private const val EXTRA_TICKET = "root_hotspot_ticket"
        private const val CHANNEL = "root_hotspot_experiment"
        private const val NOTIFICATION_ID = 120
        private val tickets = RootHotspotServiceLaunch(SystemClock::elapsedRealtime)

        private fun debuggable(context: Context): Boolean =
            context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

        /** Only an explicit foreground lab caller with an independent proof
         * provider may call this. No UI/boot caller and no release activation. */
        private fun currentFence(): RootHotspotServiceLaunch.Fence? {
            val tunnel = TunnelState.snapshot()
            val epoch = RootHotspotProcessHost.idleEpoch() ?: return null
            if (tunnel.status != TunnelStatus.Idle || epoch == Long.MAX_VALUE ||
                TunnelState.snapshot() != tunnel
            ) {
                return null
            }
            return RootHotspotServiceLaunch.Fence(tunnel, epoch)
        }

        fun launch(context: Context, command: RootHotspotServiceLaunch.Command): Boolean {
            if (!debuggable(context)) return false
            val fence = currentFence() ?: return false
            val ticket = tickets.offer(command, fence) ?: return false
            return try {
                context.startForegroundService(
                    Intent(context, RootHotspotAndroidService::class.java).putExtra(EXTRA_TICKET, ticket),
                )
                true
            } catch (_: Exception) {
                tickets.revoke(ticket)
                false
            }
        }
    }
}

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
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch

/** D-163: explicit local experiment only; no boot, external Intent,
 * autostart, public listener or production release activation. */
internal class PersonalVpnAndroidService : Service() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var owned: String? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (owned != null) return START_NOT_STICKY
        if (!enabled(this)) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val id = intent?.getStringExtra(EXTRA)
        try {
            val n = notification()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(NOTICE, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
            } else {
                startForeground(NOTICE, n)
            }
        } catch (_: Exception) {
            PersonalVpnProcessHost.stop(id)
            stopSelf(startId)
            return START_NOT_STICKY
        }
        val request = PersonalVpnProcessHost.owner.take(id)
        if (request == null) {
            stopSelf(startId)
            return START_NOT_STICKY
        }
        owned = request.id
        PersonalVpnProcessHost.start(this, request)
        scope.launch {
            PersonalVpnProcessHost.state.collect {
                if (owned == request.id && it.id != request.id) stopSelf()
            }
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        val id = owned
        owned = null
        scope.cancel()
        PersonalVpnProcessHost.stop(id)
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }

    private fun notification(): Notification {
        getSystemService(NotificationManager::class.java).createNotificationChannel(
            NotificationChannel(CHANNEL, getString(R.string.personal_vpn_title), NotificationManager.IMPORTANCE_LOW),
        )
        val open = PendingIntent.getActivity(
            this, NOTICE,
            Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
        )
        return Notification.Builder(this, CHANNEL)
            .setContentTitle(getString(R.string.personal_vpn_title))
            .setContentText(getString(R.string.personal_vpn_lab_notice))
            .setSmallIcon(R.drawable.ic_stat_tunnel)
            .setContentIntent(open)
            .setVisibility(Notification.VISIBILITY_SECRET)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .build()
    }

    companion object {
        private const val EXTRA = "personal_vpn_ticket"
        private const val CHANNEL = "personal_vpn_experiment"
        private const val NOTICE = 163
        fun enabled(context: Context): Boolean =
            context.packageName == "com.dpsmpx.dppass.personalvpn" &&
                context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE != 0

        fun launch(
            context: Context, port: Int, dns: String, listenIpv4: String? = null, additional: String = "",
            broker: PersonalVpnRunOwner.BrokerOptions? = null,
            relay: PersonalVpnRunOwner.RelayOptions? = null,
        ): Boolean {
            if (!enabled(context) || port !in 1024..65535 ||
                !PersonalVpnProtectedEgressCompiler.isPublicIpv4(dns) ||
                (listenIpv4 != null && !PersonalVpnProtectedEgressCompiler.isLanIpv4(listenIpv4)) ||
                TunnelState.status.value != TunnelStatus.Idle
            ) {
                return false
            }
            val targets = PersonalVpnProtectedEgressCompiler.parseAdditionalTargets(additional).valueOrNull() ?: return false
            val request = PersonalVpnProcessHost.owner.offer(port, dns, listenIpv4, targets, broker, relay) ?: return false
            return try {
                context.startForegroundService(Intent(context, PersonalVpnAndroidService::class.java).putExtra(EXTRA, request.id))
                true
            } catch (_: Exception) {
                PersonalVpnProcessHost.stop(request.id)
                false
            }
        }
    }
}

package com.dpsmpx.dppass.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.ui.Formats

private const val CHANNEL = "tunnel"

internal fun Context.tunnelNotification(status: TunnelStatus, traffic: Traffic?): Notification {
    val nm = getSystemService(NotificationManager::class.java)
    nm.createNotificationChannel(NotificationChannel(CHANNEL, getString(R.string.notification_channel), NotificationManager.IMPORTANCE_LOW))
    fun TunnelStatus.Connected.displayName() = path.comparison?.let { "${it.label} · $profileName" } ?: profileName
    val text = when (status) {
        is TunnelStatus.Connected -> if (traffic != null && (traffic.downPerSec > 0 || traffic.upPerSec > 0)) {
            val units = resources.getStringArray(R.array.units_bytes).asList()
            val locale = resources.configuration.locales[0]
            val perSecond = getString(R.string.per_second)
            getString(
                R.string.notification_connected_traffic,
                status.displayName(),
                Formats.speed(traffic.downPerSec, units, locale, perSecond),
                Formats.speed(traffic.upPerSec, units, locale, perSecond),
            )
        } else {
            getString(R.string.notification_connected, status.displayName())
        }
        is TunnelStatus.Failed -> when (status.personalCleanup) {
            PersonalCleanup.RETRY -> getString(R.string.personal_vpn_client_cleanup_failed)
            PersonalCleanup.RESTART_REQUIRED -> getString(R.string.personal_vpn_client_restart_required)
            PersonalCleanup.NONE -> when {
                status.xrayCleanupPending -> status.reason.message
                status.trafficBlocked -> getString(R.string.vpn_blocked_note)
                else -> getString(R.string.status_failed)
            }
        }
        TunnelStatus.Stopping -> getString(R.string.status_stopping)
        is TunnelStatus.Connecting -> status.profileName?.let { getString(R.string.notification_checking, it) }
            ?: getString(R.string.notification_connecting)
        else -> getString(R.string.notification_connecting)
    }
    val open = PendingIntent.getActivity(
        this,
        0,
        Intent(this, MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
    val stop = PendingIntent.getService(
        this,
        1,
        Intent(this, DPpassVpnService::class.java).setAction(DPpassVpnService.ACTION_STOP),
        PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
    )
    // На заблокированном экране — только «DPpass подключён», без имени сервера (T9):
    // имя часто называет страну и поставщика.
    val public = Notification.Builder(this, CHANNEL)
        .setContentTitle(getString(R.string.app_name))
        .setContentText(
            getString(
                when {
                    status is TunnelStatus.Connected -> R.string.notification_public_connected
                    status is TunnelStatus.Failed && status.personalCleanup != PersonalCleanup.NONE -> R.string.personal_vpn_client_cleanup_pending
                    status is TunnelStatus.Failed && status.trafficBlocked -> R.string.status_blocked
                    status is TunnelStatus.Failed -> R.string.status_failed
                    status == TunnelStatus.Stopping -> R.string.status_stopping
                    else -> R.string.notification_connecting
                },
            ),
        )
        .setSmallIcon(R.drawable.ic_stat_tunnel)
        .build()
    val b = Notification.Builder(this, CHANNEL)
        .setContentTitle(getString(if (status is TunnelStatus.Connected) R.string.notification_title_connected else R.string.app_name))
        .setContentText(text)
        .setSmallIcon(R.drawable.ic_stat_tunnel)
        .setContentIntent(open)
        .setVisibility(Notification.VISIBILITY_PRIVATE)
        .setPublicVersion(public)
        .setOngoing(true)
        .setOnlyAlertOnce(true)
        .setCategory(Notification.CATEGORY_SERVICE)
    if (status is TunnelStatus.Failed && status.xrayCleanupPending) {
        b.setStyle(Notification.BigTextStyle().bigText(text))
    }
    if (status !is TunnelStatus.Failed || status.personalCleanup != PersonalCleanup.RESTART_REQUIRED) {
        val label = if (status is TunnelStatus.Failed && status.personalCleanup == PersonalCleanup.RETRY) {
            R.string.personal_vpn_client_retry_stop
        } else {
            R.string.action_disconnect
        }
        b.addAction(Notification.Action.Builder(Icon.createWithResource(this, R.drawable.ic_power), getString(label), stop).build())
    }
    // Без VPN (D-95): куда направить приложения — адрес и порт, без логина и пароля.
    TunnelState.localProxy.value?.takeIf { status is TunnelStatus.Connected }?.let { b.setSubText(getString(R.string.local_proxy_connected, it.port)) }
    if (status is TunnelStatus.Connected) {
        // Время с подключения считает сама шторка — без обновлений уведомления.
        b.setWhen(status.sinceMillis).setShowWhen(true).setUsesChronometer(true)
    } else {
        b.setShowWhen(false)
    }
    return b.build()
}

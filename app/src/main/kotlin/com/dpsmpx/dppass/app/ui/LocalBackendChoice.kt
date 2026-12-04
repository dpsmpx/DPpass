package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.content.Context
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.LocalAutoExecutor
import com.dpsmpx.dppass.app.RootDpiExecutor
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.connection.Zapret2VpnStrategy

/** Общий выбор локального исполнителя на главном экране и в настройках. */
internal object LocalBackendChoice {
    fun label(context: Context, backend: Zapret2Backend): Int = when (backend) {
        Zapret2Backend.OFF -> R.string.zapret2_off
        Zapret2Backend.VPN_SERVICE -> R.string.local_backend_auto
        Zapret2Backend.BYEDPI_VPN -> R.string.local_backend_byedpi_vpn
        Zapret2Backend.ROOT, Zapret2Backend.BYEDPI_ROOT, Zapret2Backend.ROOT_SOCKET, Zapret2Backend.ROOT_SOCKET_AUTO, Zapret2Backend.ROOT_PACKET ->
            checkNotNull(RootDpiExecutor.of(backend)).label
    }

    fun show(host: Host, includeProvider: Boolean) = showChoices(host, includeProvider, reference = false)

    private fun showChoices(host: Host, includeProvider: Boolean, reference: Boolean) {
        val activity = host.activity
        val expected = host.prefs.zapret2Backend
        val choices = if (reference) {
            listOf(Zapret2Backend.BYEDPI_VPN, Zapret2Backend.ROOT_SOCKET, Zapret2Backend.ROOT_PACKET, Zapret2Backend.ROOT, Zapret2Backend.BYEDPI_ROOT)
        } else {
            LocalAutoExecutor.entries.map { it.backend }
        }
        val options = (if (includeProvider && !reference) listOf(Zapret2Backend.OFF) + choices else choices)
            .filter { RootDpiExecutor.of(it)?.unavailable(activity) == null }
        val selected = options.indexOf(expected)
        val labels = options.map { activity.getString(label(activity, it)) }.toTypedArray()
        Ui.secure(
            AlertDialog.Builder(activity)
                .setTitle(if (reference) R.string.local_backend_reference else R.string.local_backend_choose)
                .setSingleChoiceItems(labels, selected) { dialog, which ->
                    dialog.dismiss()
                    if (host.prefs.zapret2Backend != expected) {
                        host.toast(activity.getString(R.string.local_backend_changed))
                    } else {
                        select(host, options[which])
                    }
                }.setNegativeButton(android.R.string.cancel, null)
                .setNeutralButton(if (reference) R.string.local_backend_choose else R.string.local_backend_reference) { _, _ ->
                    showChoices(host, includeProvider, !reference)
                }.show(),
        )
    }

    fun select(host: Host, requested: Zapret2Backend) {
        val expected = host.prefs.zapret2Backend
        if (requested == expected) return
        val activity = host.activity
        val unavailable = RootDpiExecutor.of(requested)?.unavailable(activity)
        if (unavailable != null) {
            host.toast(activity.getString(unavailable))
            return
        }
        fun canApply(): Boolean {
            if (host.prefs.zapret2Backend != expected) {
                host.toast(activity.getString(R.string.local_backend_changed))
                return false
            }
            if (requested in setOf(Zapret2Backend.ROOT_SOCKET, Zapret2Backend.ROOT_SOCKET_AUTO, Zapret2Backend.ROOT_PACKET) &&
                !maySelectNativeRoot(TunnelState.status.value)
            ) {
                host.toast(activity.getString(R.string.local_backend_root_disconnect))
                return false
            }
            return true
        }
        fun apply() {
            if (!canApply()) return
            host.prefs.zapret2Backend = requested
            if (requested == Zapret2Backend.VPN_SERVICE) host.prefs.zapret2VpnStrategy = Zapret2VpnStrategy.AUTO
            host.reconnectIfBusy(rootBackend = requested.takeIf { it.rooted })
            host.changed()
        }
        if (Zapret2Backend.requiresRootConfirmation(expected, requested)) {
            if (!canApply()) return
            val message = when (requested) {
                Zapret2Backend.ROOT_SOCKET -> R.string.local_backend_root_socket_confirm
                Zapret2Backend.ROOT_SOCKET_AUTO -> R.string.local_backend_root_socket_auto_confirm
                Zapret2Backend.ROOT_PACKET -> R.string.local_backend_root_packet_confirm
                else -> R.string.local_backend_root_confirm
            }
            Ui.secure(
                AlertDialog.Builder(activity).setTitle(R.string.local_backend_confirm)
                    .setMessage(activity.getString(message, activity.getString(label(activity, requested))))
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.local_backend_confirm) { _, _ -> apply() }.show(),
            )
        } else {
            apply()
        }
    }

    internal fun maySelectNativeRoot(status: TunnelStatus): Boolean = !status.busy && status != TunnelStatus.Stopping
}

package com.dpsmpx.dppass.app.ui

import android.content.Context
import android.net.ConnectivityManager
import android.view.View
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.PersonalVpnPhysicalNetwork
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.connection.PersonalVpnRelayProbe
import com.dpsmpx.dppass.diagnostics.Secret
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Explicit one-shot diagnostic on the validated physical network.
 * Never starts a VPN, uses a recovery token, or logs input. Result
 * belongs only to the same attached dialog and unchanged inputs.
 */
internal object PersonalVpnRelayDiagnostic {
    fun controls(
        context: Context, scope: CoroutineScope, origin: () -> String,
        token: () -> Secret, allowed: () -> Boolean,
    ): View {
        val label = Ui.text(
            context, R.style.Text_DPpass_Secondary,
            context.getString(R.string.personal_vpn_relay_probe_note),
        )
        val button = Ui.button(context, R.string.personal_vpn_relay_probe, Ui.Style.OUTLINE)
        button.setOnClickListener {
            if (!allowed() || TunnelState.status.value != TunnelStatus.Idle) return@setOnClickListener
            val address = origin()
            val credential = token()
            val network = PersonalVpnPhysicalNetwork.select(context.getSystemService(ConnectivityManager::class.java))
            val probe = network?.let { PersonalVpnRelayProbe.createBound(address, credential, it::openHttps) }
            if (network == null || probe == null) {
                label.setText(R.string.personal_vpn_relay_probe_failed)
                return@setOnClickListener
            }
            button.isEnabled = false
            label.setText(R.string.personal_vpn_relay_probe_running)
            scope.launch {
                val result = withContext(Dispatchers.IO) { probe.check(network::current) }
                if (!button.isAttachedToWindow) return@launch
                button.isEnabled = true
                if (!allowed() || TunnelState.status.value != TunnelStatus.Idle ||
                    origin() != address || token() != credential || !network.current()
                ) {
                    label.setText(R.string.personal_vpn_relay_probe_note)
                    return@launch
                }
                label.text = if (result == null) {
                    context.getString(R.string.personal_vpn_relay_probe_failed)
                } else {
                    context.getString(
                        R.string.personal_vpn_relay_probe_result, result.elapsedMillis,
                        context.getString(if (result.attached) R.string.personal_vpn_relay_probe_attached else R.string.personal_vpn_relay_probe_waiting),
                        context.getString(if (result.peerAttached) R.string.personal_vpn_relay_probe_attached else R.string.personal_vpn_relay_probe_waiting),
                    )
                }
            }
        }
        return Ui.column(context, 4).apply {
            addView(button, Ui.matchWidth())
            addView(label, Ui.matchWidth())
        }
    }
}

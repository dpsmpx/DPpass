package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.text.InputType
import android.view.View
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.AppGraph
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.connection.PersonalVpnManagement
import com.dpsmpx.dppass.connection.PersonalVpnRoster
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** D-157: local public-key management only. No invitations on the wire,
 * private key export, connection status inference or start button. */
internal class PersonalVpnScreen(host: Host) : SubScreen(host, R.string.personal_vpn_title) {
    private val panel = Ui.column(context, 12)
    private var shown = false
    private var working = false
    private var loaded = false
    private var roster: PersonalVpnRoster? = null
    private var problemText: String? = null
    private var publicQr: AlertDialog? = null
    private var screenEpoch = 0L

    override fun content(): View = panel

    override fun onShown() {
        shown = true
        if (!working) operate { it.inspect() }
    }

    override fun onHidden() {
        shown = false
        screenEpoch++
        publicQr?.dismiss()
        publicQr = null
        roster = null
        loaded = false
        problemText = null
    }

    override fun render(status: TunnelStatus) {
        if (!shown) return
        drawRoster()
    }

    private fun drawRoster() {
        if (!shown) return
        panel.removeAllViews()
        panel.addView(Ui.card(context).apply {
            addView(Ui.text(context, R.style.Text_DPpass_Body, context.getString(R.string.personal_vpn_disabled)))
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_note)))
        }, Ui.matchWidth())
        panel.addView(Ui.button(context, R.string.personal_vpn_client_title, Ui.Style.OUTLINE).apply {
            setOnClickListener { if (!working) host.push(PersonalVpnClientScreen(host)) }
        }, Ui.matchWidth())
        if (working) {
            panel.addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_loading)))
            return
        }
        problemText?.let { panel.addView(Ui.text(context, R.style.Text_DPpass_Secondary, it)) }
        val current = roster
        if (!loaded) {
            panel.addView(Ui.button(context, R.string.personal_vpn_refresh, Ui.Style.OUTLINE).apply {
                setOnClickListener { operate { it.inspect() } }
            }, Ui.matchWidth())
            return
        }
        if (current == null) {
            panel.addView(Ui.button(context, R.string.personal_vpn_initialize, Ui.Style.PRIMARY).apply {
                setOnClickListener {
                    confirmAction(R.string.personal_vpn_initialize, context.getString(R.string.personal_vpn_initialize_note)) {
                        operate { it.initialize() }
                    }
                }
            }, Ui.matchWidth())
            return
        }
        panel.addView(Ui.card(context).apply {
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_fingerprint)))
            addView(Ui.text(context, R.style.Text_DPpass_Body, current.serverId).apply { setTextIsSelectable(true) })
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_public_key)))
            addView(Ui.text(context, R.style.Text_DPpass_Body, current.serverPublicKey).apply { setTextIsSelectable(true) })
        }, Ui.matchWidth())
        panel.addView(Ui.section(context, context.getString(R.string.personal_vpn_clients, current.peers.size, 16)))
        panel.addView(Ui.listCard(context).apply {
            for (peer in current.peers.sortedBy { it.slot }) {
                addView(Ui.ListRow(context, R.drawable.ic_key, peer.allowedIpv4)
                    .subtitle(peer.publicKey)
                    .onClick { askAssignment(peer.publicKey) }
                    .trailing(Ui.iconButton(context, R.drawable.ic_delete, context.getString(R.string.personal_vpn_revoke)) {
                        confirmAction(R.string.personal_vpn_revoke, context.getString(R.string.personal_vpn_revoke_note, peer.publicKey)) {
                            operate { it.revoke(peer.publicKey) }
                        }
                    }), Ui.matchWidth())
                addView(Ui.divider(context))
            }
            addView(Ui.ListRow(context, R.drawable.ic_add, context.getString(R.string.personal_vpn_add))
                .onClick { askPeerKey() }, Ui.matchWidth())
        }, Ui.matchWidth())
        panel.addView(Ui.button(context, R.string.personal_vpn_refresh, Ui.Style.OUTLINE).apply {
            setOnClickListener { operate { it.inspect() } }
        }, Ui.matchWidth())
    }

    private fun confirmAction(title: Int, message: String, action: () -> Unit) {
        if (!shown || working) return
        Ui.secure(AlertDialog.Builder(context)
            .setTitle(title)
            .setMessage(message)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ -> if (shown && !working) action() }
            .show())
    }

    private fun askPeerKey() {
        if (!shown || working || roster == null) return
        val field = Ui.field(context, R.string.personal_vpn_public_key, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS).apply {
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        Ui.secure(AlertDialog.Builder(context)
            .setTitle(R.string.personal_vpn_add)
            .setMessage(R.string.personal_vpn_add_note)
            .setView(field)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val key = field.text.toString().trim()
                if (shown && !working) confirmAction(
                    R.string.personal_vpn_add, context.getString(R.string.personal_vpn_confirm_key, key),
                ) { operate { it.approveLocal(key) } }
            }.show())
    }

    private fun askAssignment(clientKey: String) {
        if (!shown || working) return
        val endpoint = Ui.field(context, R.string.personal_vpn_endpoint)
        val port = Ui.field(context, R.string.personal_vpn_port, InputType.TYPE_CLASS_NUMBER).apply { setText("51820") }
        val dns = Ui.field(context, R.string.personal_vpn_dns)
        val body = Ui.column(context, 12).apply {
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_draft_note)))
            addView(endpoint, Ui.matchWidth())
            addView(port, Ui.matchWidth())
            addView(dns, Ui.matchWidth())
        }
        Ui.secure(AlertDialog.Builder(context)
            .setTitle(R.string.personal_vpn_assignment)
            .setView(body)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(android.R.string.ok) { _, _ ->
                if (!shown || working) return@setPositiveButton
                val number = port.text.toString().toIntOrNull()
                if (number == null) {
                    host.toast(context.getString(R.string.personal_vpn_assignment_mismatch))
                    return@setPositiveButton
                }
                issueAssignment(clientKey, endpoint.text.toString().trim(), number, dns.text.toString().trim())
            }.show())
    }

    private fun issueAssignment(clientKey: String, endpoint: String, port: Int, dns: String) {
        val manager = host.graph?.personalVpn ?: return
        if (!shown || working) return
        working = true
        val epoch = screenEpoch
        drawRoster()
        host.scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    if (!AppGraph.storageRecovery.acquirePersonalVpn()) {
                        Outcome.failure(DiagCode.STORAGE_READ_FAILED, context.getString(R.string.personal_vpn_unavailable))
                    } else {
                        try { manager.clientAssignment(clientKey, endpoint, port, dns) } finally { AppGraph.storageRecovery.releasePersonalVpn() }
                    }
                }
                if (!shown || epoch != screenEpoch) return@launch
                when (result) {
                    is Outcome.Failure -> host.problem(context.getString(R.string.personal_vpn_assignment), result.errors.first())
                    is Outcome.Success -> {
                        publicQr?.dismiss()
                        publicQr = PersonalVpnQr.show(context, R.string.personal_vpn_assignment, R.string.personal_vpn_public_qr_note, result.value)
                    }
                }
            } finally {
                working = false
                if (shown) drawRoster()
            }
        }
    }

    private fun operate(action: (PersonalVpnManagement) -> Outcome<PersonalVpnRoster?>) {
        if (!shown || working) return
        val manager = host.graph?.personalVpn
        if (manager == null) {
            problemText = context.getString(R.string.personal_vpn_unavailable)
            roster = null
            loaded = false
            drawRoster()
            return
        }
        working = true
        problemText = null
        drawRoster()
        host.scope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    if (!AppGraph.storageRecovery.acquirePersonalVpn()) {
                        Outcome.failure(DiagCode.STORAGE_READ_FAILED, context.getString(R.string.personal_vpn_unavailable))
                    } else {
                        try { action(manager) } finally { AppGraph.storageRecovery.releasePersonalVpn() }
                    }
                }
                if (shown) {
                    when (result) {
                        is Outcome.Success -> {
                            loaded = true
                            roster = result.value
                        }
                        is Outcome.Failure -> {
                            loaded = false
                            roster = null
                            problemText = result.errors.first().message
                        }
                    }
                }
            } finally {
                working = false
                if (shown) drawRoster()
            }
        }
    }
}

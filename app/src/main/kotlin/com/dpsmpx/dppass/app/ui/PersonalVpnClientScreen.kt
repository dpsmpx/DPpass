package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.net.ConnectivityManager
import android.text.InputFilter
import android.text.InputType
import android.view.View
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.AppGraph
import com.dpsmpx.dppass.app.MainActivity
import com.dpsmpx.dppass.app.PersonalCleanup
import com.dpsmpx.dppass.app.PersonalVpnAndroidService
import com.dpsmpx.dppass.app.PersonalVpnClientControls
import com.dpsmpx.dppass.app.PersonalVpnClientStartTickets
import com.dpsmpx.dppass.app.PersonalVpnPhysicalNetwork
import com.dpsmpx.dppass.app.TunnelState
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.connection.PersonalVpnClientBundle
import com.dpsmpx.dppass.connection.PersonalVpnRecoveryCoordinator
import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerHttps
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.dpsmpx.dppass.engine.xray.PersonalVpnIdentity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Local client draft: keys never stored by the server or transferred to it.
 * Activity pause hides secret QR; the same screen retains its draft in RAM.
 * Explicit reset or dropping the screen discards it; no automatic connection. */
internal class PersonalVpnClientScreen(host: Host, initialBundle: String? = null) : SubScreen(host, R.string.personal_vpn_client_title) {
    private val panel = Ui.column(context, 12)
    private var statusLabel: android.widget.TextView? = null
    private var disconnectButton: android.widget.TextView? = null
    private val idleControls = mutableListOf<View>()
    private var identity: PersonalVpnIdentity? = null
    private var pendingBundle = initialBundle
    private var visible = false
    private var epoch = 0L
    private var generating = false
    private var qr: AlertDialog? = null
    private var refreshDialog: AlertDialog? = null
    private var refreshJob: Job? = null
    private val assignment = Ui.field(
        context, R.string.personal_vpn_assignment,
        InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS,
    ).apply {
        filters = arrayOf(InputFilter.LengthFilter(2048))
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        isSingleLine = false
        inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
        minLines = 4
    }
    private val fingerprint = Ui.field(context, R.string.personal_vpn_fingerprint, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS).apply {
        filters = arrayOf(InputFilter.LengthFilter(64))
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
    }

    override fun content(): View = panel
    override fun onShown() {
        visible = true
        drawClient()
        val wire = pendingBundle
        pendingBundle = null
        if (wire != null) loadPair { importBundle(wire) }
    }
    override fun onHidden() {
        visible = false
        pendingBundle = null
        epoch++
        qr?.dismiss()
        qr = null
        refreshDialog?.dismiss()
        refreshDialog = null
        refreshJob?.cancel()
        refreshJob = null
        generating = false
        panel.removeAllViews()
        statusLabel = null
        disconnectButton = null
        idleControls.clear()
    }

    override fun render(status: TunnelStatus) {
        if (!visible) return
        val controls = PersonalVpnClientControls.forStatus(status)
        statusLabel?.text = when (status) {
            TunnelStatus.Idle -> context.getString(R.string.status_off)
            is TunnelStatus.Connecting -> status.profileName ?: context.getString(R.string.status_connecting)
            is TunnelStatus.Connected -> status.profileName + "\n" + context.getString(R.string.status_connected)
            TunnelStatus.Stopping -> context.getString(R.string.status_stopping)
            is TunnelStatus.Failed -> buildString {
                append(context.getString(R.string.status_failed))
                when (status.personalCleanup) {
                    PersonalCleanup.NONE -> Unit
                    PersonalCleanup.RETRY -> append("\n").append(context.getString(R.string.personal_vpn_client_cleanup_failed))
                    PersonalCleanup.RESTART_REQUIRED -> append("\n").append(context.getString(R.string.personal_vpn_client_restart_required))
                }
                if (status.trafficBlocked) append("\n").append(context.getString(R.string.status_blocked))
            }
        }
        disconnectButton?.setText(
            if (status is TunnelStatus.Failed && status.personalCleanup == PersonalCleanup.RETRY) {
                R.string.personal_vpn_client_retry_stop
            } else {
                R.string.action_disconnect
            },
        )
        disconnectButton?.isEnabled = controls.canDisconnect
        idleControls.forEach { it.isEnabled = controls.canConnect && !generating }
    }

    private fun drawClient() {
        if (!visible) return
        panel.removeAllViews()
        statusLabel = null
        disconnectButton = null
        idleControls.clear()
        if (PersonalVpnAndroidService.enabled(context)) {
            panel.addView(
                Ui.card(context).apply {
                    addView(
                        Ui.text(
                            context, R.style.Text_DPpass_Secondary,
                            context.getString(R.string.personal_vpn_client_status_title),
                        ),
                    )
                    addView(Ui.text(context, R.style.Text_DPpass_Body).also { statusLabel = it }, Ui.matchWidth())
                    addView(
                        Ui.button(context, R.string.action_disconnect, Ui.Style.OUTLINE).apply {
                            disconnectButton = this
                            setOnClickListener {
                                if (PersonalVpnClientControls.forStatus(TunnelState.status.value).canDisconnect) host.disconnect()
                            }
                        },
                        Ui.matchWidth(),
                    )
                },
                Ui.matchWidth(),
            )
        }
        panel.addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_client_note)))
        val client = identity
        if (client == null) {
            panel.addView(
                Ui.button(context, R.string.personal_vpn_generate_client, Ui.Style.PRIMARY).apply {
                    isEnabled = !generating
                    setOnClickListener { generateClient() }
                },
                Ui.matchWidth(),
            )
            panel.addView(
                Ui.button(context, R.string.personal_vpn_load_pair, Ui.Style.OUTLINE).apply {
                    isEnabled = !generating
                    setOnClickListener { loadPair() }
                },
                Ui.matchWidth(),
            )
            render(TunnelState.status.value)
            return
        }
        panel.addView(
            Ui.card(context).apply {
                addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_public_key)))
                addView(Ui.text(context, R.style.Text_DPpass_Body, client.publicKey).apply { setTextIsSelectable(true) })
                addView(
                    Ui.button(context, R.string.personal_vpn_copy, Ui.Style.OUTLINE).apply {
                        setOnClickListener { Ui.copy(context, context.getString(R.string.personal_vpn_public_key), client.publicKey, sensitive = true) }
                    },
                    Ui.matchWidth(),
                )
            },
            Ui.matchWidth(),
        )
        panel.addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_assignment_note)))
        panel.addView(assignment, Ui.matchWidth())
        panel.addView(fingerprint, Ui.matchWidth())
        panel.addView(
            Ui.button(context, R.string.personal_vpn_make_config, Ui.Style.PRIMARY).apply {
                setOnClickListener { confirmConfig() }
            },
            Ui.matchWidth(),
        )
        panel.addView(
            Ui.button(context, R.string.personal_vpn_save_pair, Ui.Style.OUTLINE).apply {
                isEnabled = !generating
                setOnClickListener { changePair(save = true) }
            },
            Ui.matchWidth(),
        )
        if (PersonalVpnAndroidService.enabled(context)) {
            panel.addView(
                Ui.button(context, R.string.personal_vpn_client_connect, Ui.Style.PRIMARY).apply {
                    idleControls.add(this)
                    setOnClickListener { confirmConnect() }
                },
                Ui.matchWidth(),
            )
            panel.addView(
                Ui.button(context, R.string.personal_vpn_relay_connect, Ui.Style.OUTLINE).apply {
                    idleControls.add(this)
                    setOnClickListener { confirmConnect(relayOnly = true) }
                },
                Ui.matchWidth(),
            )
            panel.addView(
                Ui.button(context, R.string.personal_vpn_bundle_import, Ui.Style.OUTLINE).apply {
                    idleControls.add(this)
                    setOnClickListener { importBundle() }
                },
                Ui.matchWidth(),
            )
        }
        panel.addView(
            Ui.button(context, R.string.personal_vpn_refresh_pair, Ui.Style.OUTLINE).apply {
                isEnabled = !generating
                setOnClickListener { confirmRefresh() }
            },
            Ui.matchWidth(),
        )
        panel.addView(
            Ui.button(context, R.string.personal_vpn_forget_pair, Ui.Style.OUTLINE).apply {
                isEnabled = !generating
                setOnClickListener { changePair(save = false) }
            },
            Ui.matchWidth(),
        )
        panel.addView(
            Ui.button(context, R.string.personal_vpn_discard_client, Ui.Style.OUTLINE).apply {
                isEnabled = !generating
                setOnClickListener {
                    if (visible) {
                        Ui.secure(
                            AlertDialog.Builder(context)
                                .setTitle(R.string.personal_vpn_discard_client)
                                .setMessage(R.string.personal_vpn_discard_note)
                                .setNegativeButton(android.R.string.cancel, null)
                                .setPositiveButton(android.R.string.ok) { _, _ ->
                                    if (visible) {
                                        epoch++
                                        qr?.dismiss()
                                        qr = null
                                        identity = null
                                        assignment.text.clear()
                                        fingerprint.text.clear()
                                        drawClient()
                                    }
                                }.show(),
                        )
                    }
                }
            },
            Ui.matchWidth(),
        )
        render(TunnelState.status.value)
    }

    private fun importBundle(initialText: String? = null) {
        val client = identity ?: return
        if (!visible || generating || TunnelState.status.value != TunnelStatus.Idle) return
        val expected = fingerprint.text.toString().trim().lowercase(java.util.Locale.ROOT)
        if (!expected.matches(Regex("[a-f0-9]{64}"))) {
            host.toast(context.getString(R.string.personal_vpn_assignment_mismatch))
            return
        }
        val before = epoch
        val wire = Ui.field(context, R.string.personal_vpn_bundle_import, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS).apply {
            filters = arrayOf(InputFilter.LengthFilter(PersonalVpnClientBundle.MAX_TEXT))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            setText(initialText.orEmpty())
        }
        val password = Ui.field(context, R.string.personal_vpn_bundle_password, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD).apply {
            filters = arrayOf(InputFilter.LengthFilter(256))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        val fields = Ui.column(context, 8).apply {
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_bundle_note)))
            addView(wire, Ui.matchWidth())
            addView(password, Ui.matchWidth())
        }
        refreshDialog?.dismiss()
        refreshDialog = Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.personal_vpn_bundle_import)
                .setView(fields)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (!visible || generating || epoch != before || identity !== client) return@setPositiveButton
                    val text = wire.text.toString().trim()
                    val chars = CharArray(password.text.length) { password.text[it] }
                    wire.text.clear()
                    password.text.clear()
                    generating = true
                    drawClient()
                    refreshJob = host.scope.launch {
                        val result = try {
                            withContext(Dispatchers.IO) { PersonalVpnClientBundle.open(text, chars, client.publicKey, expected) }
                        } finally { chars.fill(' ') }
                        if (!visible || epoch != before || identity !== client) return@launch
                        generating = false
                        drawClient()
                        val bundle = result.valueOrNull()
                        // Never replace a saved pairing or silently trust an
                        // assignment imported with the token.
                        val savedDraft = PersonalVpnClientConfig.decode(assignment.text.toString().trim()).valueOrNull()
                        if (bundle == null || bundle.assignment != savedDraft ||
                            fingerprint.text.toString().trim().lowercase(java.util.Locale.ROOT) != expected
                        ) {
                            host.toast(context.getString(R.string.personal_vpn_bundle_failed))
                        } else {
                            confirmConnect(relayOnly = true, imported = bundle)
                        }
                    }
                }.show().apply {
                    setOnDismissListener { wire.text.clear(); password.text.clear() }
                },
        )
    }

    private fun confirmConnect(relayOnly: Boolean = false, imported: PersonalVpnClientBundle.Preview? = null) {
        val client = identity ?: return
        if (!visible || generating || TunnelState.status.value != TunnelStatus.Idle) return
        val expected = PersonalVpnClientConfig.decode(assignment.text.toString().trim()).valueOrNull()
        if (expected == null || expected.clientPublicKey != client.publicKey ||
            expected.serverId != fingerprint.text.toString().trim().lowercase(java.util.Locale.ROOT)
        ) {
            host.toast(context.getString(R.string.personal_vpn_assignment_mismatch))
            return
        }
        val before = epoch
        val origin = Ui.field(
            context, if (relayOnly) R.string.personal_vpn_relay_origin else R.string.personal_vpn_broker_origin,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI,
        ).apply {
            filters = arrayOf(InputFilter.LengthFilter(2048))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        val token = Ui.field(
            context, if (relayOnly) R.string.personal_vpn_relay_token else R.string.personal_vpn_broker_token,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD,
        ).apply {
            filters = arrayOf(InputFilter.LengthFilter(43))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        val recovery = Ui.field(
            context, R.string.personal_vpn_relay_recovery_token,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD,
        ).apply {
            filters = arrayOf(InputFilter.LengthFilter(43))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        if (imported != null) {
            if (!relayOnly || imported.assignment != expected) return
            origin.setText(imported.origin)
            origin.isEnabled = false
            token.visibility = View.GONE
            recovery.visibility = View.GONE
        }
        // Keep imported credentials in their typed wrappers, never in editable views.
        fun relayCredential(): Secret = imported?.capability ?: Secret(token.text.toString())
        fun recoveryCredential(): Secret? = if (imported != null) {
            imported.recovery
        } else {
            recovery.text.toString().takeIf { it.isNotEmpty() }?.let(::Secret)
        }
        val fields = Ui.column(context, 8)
        fields.addView(
            Ui.text(
                context, R.style.Text_DPpass_Secondary,
                context.getString(R.string.personal_vpn_client_connect_note, expected.endpoint, expected.port),
            ),
        )
        val persistent = android.widget.CheckBox(context).apply {
            text = context.getString(R.string.personal_vpn_relay_persistent)
        }
        val directFirst = android.widget.CheckBox(context).apply {
            text = context.getString(R.string.personal_vpn_relay_direct_first)
        }
        val returnDirect = android.widget.CheckBox(context).apply {
            text = context.getString(R.string.personal_vpn_relay_return_direct)
        }
        if (relayOnly) {
            fields.addView(directFirst, Ui.matchWidth())
            fields.addView(persistent, Ui.matchWidth())
            fields.addView(returnDirect, Ui.matchWidth())
            fields.addView(
                Ui.text(
                    context, R.style.Text_DPpass_Secondary,
                    context.getString(R.string.personal_vpn_relay_return_note),
                ),
            )
            fields.addView(
                Ui.text(
                    context, R.style.Text_DPpass_Secondary,
                    context.getString(R.string.personal_vpn_relay_auto_note),
                ),
            )
        }
        fields.addView(
            Ui.text(
                context, R.style.Text_DPpass_Secondary,
                context.getString(if (relayOnly) R.string.personal_vpn_relay_note else R.string.personal_vpn_client_auto_refresh_note),
            ),
        )
        fields.addView(origin, Ui.matchWidth())
        fields.addView(token, Ui.matchWidth())
        if (relayOnly) {
            fields.addView(recovery, Ui.matchWidth())
            fields.addView(
                PersonalVpnRelayDiagnostic.controls(
                    context, host.scope,
                    { origin.text.toString().trim() }, ::relayCredential,
                    { visible && epoch == before && identity === client },
                ),
                Ui.matchWidth(),
            )
        }
        refreshDialog?.dismiss()
        refreshDialog = Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(if (relayOnly) R.string.personal_vpn_relay_connect else R.string.personal_vpn_client_connect)
                .setView(android.widget.ScrollView(context).apply { addView(fields) })
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    val address = origin.text.toString().trim()
                    val credential = relayCredential()
                    val recoveryToken = recoveryCredential()
                    recovery.text.clear()
                    token.text.clear()
                    if (!visible || generating || epoch != before || identity !== client ||
                        !PersonalVpnClientControls.forStatus(TunnelState.status.value).canConnect
                    ) {
                        return@setPositiveButton
                    }
                    if (relayOnly) {
                        val options = PersonalVpnClientStartTickets.RelayOptions.create(
                            address, credential, persistent.isChecked, directFirst.isChecked,
                            recoveryToken, returnDirect = returnDirect.isChecked,
                        )
                        if (options == null) {
                            host.toast(context.getString(R.string.personal_vpn_relay_failed))
                            return@setPositiveButton
                        }
                        (host.activity as? MainActivity)?.connectPersonalClient(PersonalVpnClientStartTickets.Request(expected, relay = options))
                        return@setPositiveButton
                    }
                    val broker = if (address.isEmpty() && credential.isEmpty) {
                        null
                    } else {
                        val options = PersonalVpnClientStartTickets.BrokerOptions.create(address, credential)
                        if (options == null) {
                            host.toast(context.getString(R.string.personal_vpn_refresh_failed))
                            return@setPositiveButton
                        }
                        options
                    }
                    (host.activity as? MainActivity)?.connectPersonalClient(PersonalVpnClientStartTickets.Request(expected, broker))
                }.show().apply {
                    setOnDismissListener { token.text.clear(); recovery.text.clear() }
                },
        )
    }

    private fun confirmRefresh() {
        val client = identity ?: return
        val store = host.graph?.personalVpnClient ?: return
        if (!visible || generating) return
        val fields = Ui.column(context, 8)
        val origin = Ui.field(context, R.string.personal_vpn_broker_origin, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI).apply {
            filters = arrayOf(InputFilter.LengthFilter(2048))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        val token = Ui.field(context, R.string.personal_vpn_broker_token, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD).apply {
            filters = arrayOf(InputFilter.LengthFilter(43))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        fields.addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_refresh_pair_note)))
        fields.addView(origin, Ui.matchWidth())
        fields.addView(token, Ui.matchWidth())
        val before = epoch
        refreshDialog?.dismiss()
        refreshDialog = Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.personal_vpn_refresh_pair)
                .setView(fields)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (!visible || generating || before != epoch || identity !== client) return@setPositiveButton
                    val endpoint = origin.text.toString().trim()
                    val credential = Secret(token.text.toString())
                    token.text.clear()
                    val manager = context.getSystemService(ConnectivityManager::class.java)
                    val network = manager?.let { PersonalVpnPhysicalNetwork.select(it) }
                    if (network == null) {
                        host.toast(context.getString(R.string.personal_vpn_unavailable))
                        return@setPositiveButton
                    }
                    val transport = PersonalVpnRendezvousBrokerHttps.createBound(endpoint, credential, network::openHttps)
                    val session = transport.valueOrNull()?.session()
                    if (session == null) {
                        host.toast(context.getString(R.string.personal_vpn_refresh_failed))
                        return@setPositiveButton
                    }
                    generating = true
                    drawClient()
                    refreshJob = host.scope.launch {
                        val result = withContext(Dispatchers.IO) {
                            if (!AppGraph.storageRecovery.acquirePersonalVpn()) {
                                Outcome.failure(DiagCode.STORAGE_READ_FAILED, context.getString(R.string.personal_vpn_unavailable))
                            } else {
                                try {
                                    val saved = store.load().valueOrNull()
                                    if (saved?.identity?.publicKey != client.publicKey) {
                                        Outcome.failure(DiagCode.PAIRING_REFUSED, context.getString(R.string.personal_vpn_pair_missing))
                                    } else {
                                        val recovery = PersonalVpnRecoveryCoordinator(store)
                                        val generation = recovery.beginNetwork()
                                        try { recovery.refresh(generation, session, network::current) } finally { recovery.stop() }
                                    }
                                } finally { AppGraph.storageRecovery.releasePersonalVpn() }
                            }
                        }
                        if (!visible || before != epoch) return@launch
                        generating = false
                        when (result) {
                            is Outcome.Failure -> host.problem(context.getString(R.string.personal_vpn_refresh_pair), result.errors.first())
                            is Outcome.Success -> {
                                identity = result.value.identity
                                assignment.setText(PersonalVpnClientConfig.encode(result.value.assignment).valueOrNull())
                                fingerprint.setText(result.value.assignment.serverId)
                                host.toast(context.getString(R.string.personal_vpn_refresh_success))
                            }
                        }
                        drawClient()
                    }
                }.show(),
        )
    }

    private fun loadPair(afterLoad: (() -> Unit)? = null) {
        if (!visible || generating || identity != null) return
        val store = host.graph?.personalVpnClient ?: return
        generating = true
        val before = epoch
        drawClient()
        refreshJob = host.scope.launch {
            val result = withContext(Dispatchers.IO) { withPairLease { store.load() } }
            if (!visible || epoch != before) return@launch
            generating = false
            when (result) {
                is Outcome.Failure -> host.problem(context.getString(R.string.personal_vpn_load_pair), result.errors.first())
                is Outcome.Success -> {
                    val pair = result.value
                    if (pair == null) {
                        host.toast(context.getString(R.string.personal_vpn_pair_missing))
                    } else {
                        identity = pair.identity
                        assignment.setText(PersonalVpnClientConfig.encode(pair.assignment).valueOrNull())
                        fingerprint.setText(pair.assignment.serverId)
                    }
                }
            }
            drawClient()
            if (identity != null) afterLoad?.invoke()
        }
    }

    private fun changePair(save: Boolean) {
        val client = identity ?: return
        val store = host.graph?.personalVpnClient ?: return
        if (!visible || generating) return
        val a = PersonalVpnClientConfig.decode(assignment.text.toString().trim()).valueOrNull()
        val expected = fingerprint.text.toString().trim().lowercase(java.util.Locale.ROOT)
        if (a == null || a.clientPublicKey != client.publicKey || a.serverId != expected) {
            host.toast(context.getString(R.string.personal_vpn_assignment_mismatch))
            return
        }
        val title = if (save) R.string.personal_vpn_save_pair else R.string.personal_vpn_forget_pair
        val before = epoch
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(title)
                .setMessage(if (save) R.string.personal_vpn_save_pair_note else R.string.personal_vpn_forget_pair_note)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (!visible || generating || before != epoch || identity !== client) return@setPositiveButton
                    generating = true
                    drawClient()
                    host.scope.launch {
                        val result = withContext(Dispatchers.IO) {
                            withPairLease {
                                if (save) store.pair(client, a, expected) else store.forget(client.publicKey, expected)
                            }
                        }
                        if (!visible || before != epoch) return@launch
                        generating = false
                        when (result) {
                            is Outcome.Failure -> host.problem(context.getString(title), result.errors.first())
                            is Outcome.Success -> {
                                if (!save) {
                                    identity = null
                                    assignment.text.clear()
                                    fingerprint.text.clear()
                                }
                                host.toast(context.getString(if (save) R.string.personal_vpn_pair_saved else R.string.personal_vpn_pair_forgotten))
                            }
                        }
                        drawClient()
                    }
                }.show(),
        )
    }

    private fun <T> withPairLease(action: () -> Outcome<T>): Outcome<T> {
        if (!AppGraph.storageRecovery.acquirePersonalVpn()) {
            return Outcome.failure(DiagCode.STORAGE_READ_FAILED, context.getString(R.string.personal_vpn_unavailable))
        }
        return try { action() } finally { AppGraph.storageRecovery.releasePersonalVpn() }
    }

    private fun generateClient() {
        if (!visible || generating || identity != null) return
        generating = true
        val before = epoch
        drawClient()
        host.scope.launch {
            val result = withContext(Dispatchers.IO) { PersonalVpnIdentity.generate() }
            if (!visible || epoch != before) return@launch
            generating = false
            when (result) {
                is Outcome.Failure -> host.problem(context.getString(R.string.personal_vpn_client_title), result.errors.first())
                is Outcome.Success -> identity = result.value
            }
            drawClient()
        }
    }

    private fun confirmConfig() {
        val client = identity ?: return
        if (!visible) return
        val a = when (val parsed = PersonalVpnClientConfig.decode(assignment.text.toString().trim())) {
            is Outcome.Failure -> {
                host.problem(context.getString(R.string.personal_vpn_assignment), parsed.errors.first())
                return
            }
            is Outcome.Success -> parsed.value
        }
        val expected = fingerprint.text.toString().trim().lowercase(java.util.Locale.ROOT)
        if (a.serverId != expected || a.clientPublicKey != client.publicKey) {
            host.toast(context.getString(R.string.personal_vpn_assignment_mismatch))
            return
        }
        val message = context.getString(R.string.personal_vpn_config_confirm, a.endpoint, a.port, a.dnsIpv4)
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.personal_vpn_make_config)
                .setMessage(message)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (!visible || identity !== client) return@setPositiveButton
                    when (val result = PersonalVpnClientConfig.compile(client, a, expected)) {
                        is Outcome.Failure -> host.problem(context.getString(R.string.personal_vpn_make_config), result.errors.first())
                        is Outcome.Success -> {
                            qr?.dismiss()
                            qr = PersonalVpnQr.show(
                                context, R.string.personal_vpn_make_config, R.string.personal_vpn_secret_qr_note,
                                result.value.payload.reveal(),
                            )
                        }
                    }
                }.show(),
        )
    }
}

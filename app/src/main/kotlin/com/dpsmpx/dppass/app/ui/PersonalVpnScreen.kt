package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.net.ConnectivityManager
import android.text.InputFilter
import android.text.InputType
import android.view.View
import android.widget.CheckBox
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.AppGraph
import com.dpsmpx.dppass.app.PersonalVpnAndroidService
import com.dpsmpx.dppass.app.PersonalVpnPhysicalNetwork
import com.dpsmpx.dppass.app.PersonalVpnProcessHost
import com.dpsmpx.dppass.app.PersonalVpnRunOwner
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.connection.PersonalVpnManagement
import com.dpsmpx.dppass.connection.PersonalVpnRoster
import com.dpsmpx.dppass.connection.PersonalVpnServerBundle
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler
import com.dpsmpx.dppass.engine.xray.PersonalVpnStun
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/** Local public-key management and opt-in debug-only loopback or Wi-Fi experiment.
 * Traffic activity is not a current handshake or external reachability claim. */
internal class PersonalVpnScreen(host: Host, initialBundle: String? = null) : SubScreen(host, R.string.personal_vpn_title) {
    private val panel = Ui.column(context, 12)
    private var shown = false
    private var working = false
    private var loaded = false
    private var roster: PersonalVpnRoster? = null
    private var pendingBundle = initialBundle
    private var problemText: String? = null
    private var publicQr: AlertDialog? = null
    private var bundleDialog: AlertDialog? = null
    private var bundleJob: Job? = null
    private var screenEpoch = 0L
    private var runtimeWatch: Job? = null

    override fun content(): View = panel

    override fun onShown() {
        shown = true
        if (PersonalVpnAndroidService.enabled(context)) {
            runtimeWatch?.cancel()
            runtimeWatch = host.scope.launch {
                PersonalVpnProcessHost.state.collect { snapshot ->
                    if (shown) {
                        if (snapshot.id == null && !working) operate { it.inspect() } else drawRoster()
                    }
                }
            }
        }
        if (!working && PersonalVpnProcessHost.state.value.id == null) operate { it.inspect() }
    }

    override fun onHidden() {
        shown = false
        pendingBundle = null
        runtimeWatch?.cancel()
        runtimeWatch = null
        screenEpoch++
        bundleDialog?.dismiss()
        bundleDialog = null
        bundleJob?.cancel()
        bundleJob = null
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
        val candidate = PersonalVpnAndroidService.enabled(context)
        val runtime = PersonalVpnProcessHost.state.value
        panel.addView(
            Ui.card(context).apply {
                addView(
                    Ui.text(
                        context, R.style.Text_DPpass_Body,
                        context.getString(if (candidate) R.string.personal_vpn_lab_notice else R.string.personal_vpn_disabled),
                    ),
                )
                addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_note)))
            },
            Ui.matchWidth(),
        )
        if (candidate) {
            val label = when (runtime.phase) {
                PersonalVpnRunOwner.Phase.IDLE -> R.string.personal_vpn_lab_idle
                PersonalVpnRunOwner.Phase.PENDING, PersonalVpnRunOwner.Phase.STARTING -> R.string.personal_vpn_lab_starting
                PersonalVpnRunOwner.Phase.READY -> R.string.personal_vpn_lab_ready
                PersonalVpnRunOwner.Phase.STOPPING -> R.string.personal_vpn_lab_stopping
                PersonalVpnRunOwner.Phase.CLEANUP_PENDING -> R.string.personal_vpn_lab_cleanup
                PersonalVpnRunOwner.Phase.FAILED -> R.string.personal_vpn_lab_failed
            }
            panel.addView(Ui.text(context, R.style.Text_DPpass_Body, context.getString(label)))
            if (runtime.id != null) {
                runtime.listener?.let { listener ->
                    panel.addView(Ui.text(context, R.style.Text_DPpass_Body, listener).apply { setTextIsSelectable(true) })
                }
                if (runtime.phase == PersonalVpnRunOwner.Phase.READY) {
                    if (runtime.relayEnabled) {
                        panel.addView(
                            Ui.text(
                                context, R.style.Text_DPpass_Secondary,
                                context.getString(
                                    if (runtime.dualIngress) R.string.personal_vpn_server_dual_ready else R.string.personal_vpn_server_relay_enable,
                                ),
                            ),
                        )
                    }
                    panel.addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_traffic_note)))
                    if (runtime.brokerStatus != PersonalVpnRunOwner.BrokerStatus.DISABLED) {
                        val brokerLabel = when (runtime.brokerStatus) {
                            PersonalVpnRunOwner.BrokerStatus.WAITING -> R.string.personal_vpn_owner_waiting
                            PersonalVpnRunOwner.BrokerStatus.ANSWERED -> R.string.personal_vpn_owner_answered
                            PersonalVpnRunOwner.BrokerStatus.REFUSED -> R.string.personal_vpn_owner_refused
                            PersonalVpnRunOwner.BrokerStatus.UNAVAILABLE -> R.string.personal_vpn_owner_unavailable
                            PersonalVpnRunOwner.BrokerStatus.DISABLED -> R.string.personal_vpn_owner_waiting
                        }
                        panel.addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(brokerLabel)))
                    }
                    for (peer in runtime.traffic) {
                        val activity = context.getString(
                            if (peer.slot in runtime.activeSlots) R.string.personal_vpn_traffic_active else R.string.personal_vpn_traffic_quiet,
                        )
                        panel.addView(
                            Ui.ListRow(
                                context, R.drawable.ic_key,
                                context.getString(
                                    R.string.personal_vpn_traffic_row, peer.slot, peer.uplink, peer.downlink,
                                ),
                            ).subtitle(activity).trailing(
                                Ui.iconButton(context, R.drawable.ic_delete, context.getString(R.string.personal_vpn_stop_revoke)) {
                                    confirmAction(R.string.personal_vpn_stop_revoke, context.getString(R.string.personal_vpn_stop_revoke_note, peer.slot)) {
                                        PersonalVpnProcessHost.stopAndRevoke(runtime.id, peer.slot)
                                    }
                                },
                            ),
                            Ui.matchWidth(),
                        )
                    }
                }
                panel.addView(
                    Ui.button(context, R.string.personal_vpn_lab_stop, Ui.Style.OUTLINE).apply {
                        isEnabled = runtime.phase != PersonalVpnRunOwner.Phase.STOPPING
                        setOnClickListener { PersonalVpnProcessHost.stop(runtime.id) }
                    },
                    Ui.matchWidth(),
                )
                return
            }
            panel.addView(
                Ui.button(context, R.string.personal_vpn_stun, Ui.Style.OUTLINE).apply {
                    isEnabled = !working
                    setOnClickListener { askStun() }
                },
                Ui.matchWidth(),
            )
            if (!working && loaded && roster?.peers?.isNotEmpty() == true) {
                panel.addView(
                    Ui.button(context, R.string.personal_vpn_lab_start, Ui.Style.PRIMARY).apply {
                        setOnClickListener { askLabStart() }
                    },
                    Ui.matchWidth(),
                )
                if (roster?.peers?.size == 1) {
                    panel.addView(
                        Ui.button(context, R.string.personal_vpn_server_bundle_import, Ui.Style.OUTLINE).apply {
                            isEnabled = !working
                            setOnClickListener { importServerBundle() }
                        },
                        Ui.matchWidth(),
                    )
                }
            }
        }
        panel.addView(
            Ui.button(context, R.string.personal_vpn_client_title, Ui.Style.OUTLINE).apply {
                setOnClickListener { if (!working) host.push(PersonalVpnClientScreen(host)) }
            },
            Ui.matchWidth(),
        )
        if (working) {
            panel.addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_loading)))
            return
        }
        problemText?.let { panel.addView(Ui.text(context, R.style.Text_DPpass_Secondary, it)) }
        val current = roster
        if (!loaded) {
            panel.addView(
                Ui.button(context, R.string.personal_vpn_refresh, Ui.Style.OUTLINE).apply {
                    setOnClickListener { operate { it.inspect() } }
                },
                Ui.matchWidth(),
            )
            return
        }
        if (current == null) {
            panel.addView(
                Ui.button(context, R.string.personal_vpn_initialize, Ui.Style.PRIMARY).apply {
                    setOnClickListener {
                        confirmAction(R.string.personal_vpn_initialize, context.getString(R.string.personal_vpn_initialize_note)) {
                            operate { it.initialize() }
                        }
                    }
                },
                Ui.matchWidth(),
            )
            return
        }
        panel.addView(
            Ui.card(context).apply {
                addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_fingerprint)))
                addView(Ui.text(context, R.style.Text_DPpass_Body, current.serverId).apply { setTextIsSelectable(true) })
                addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_public_key)))
                addView(Ui.text(context, R.style.Text_DPpass_Body, current.serverPublicKey).apply { setTextIsSelectable(true) })
            },
            Ui.matchWidth(),
        )
        panel.addView(Ui.section(context, context.getString(R.string.personal_vpn_clients, current.peers.size, 16)))
        panel.addView(
            Ui.listCard(context).apply {
                for (peer in current.peers.sortedBy { it.slot }) {
                    addView(
                        Ui.ListRow(context, R.drawable.ic_key, peer.allowedIpv4)
                            .subtitle(peer.publicKey)
                            .onClick { askAssignment(peer.publicKey) }
                            .trailing(
                                Ui.iconButton(context, R.drawable.ic_delete, context.getString(R.string.personal_vpn_revoke)) {
                                    confirmAction(R.string.personal_vpn_revoke, context.getString(R.string.personal_vpn_revoke_note, peer.publicKey)) {
                                        operate { it.revoke(peer.publicKey) }
                                    }
                                },
                            ),
                        Ui.matchWidth(),
                    )
                    addView(Ui.divider(context))
                }
                addView(
                    Ui.ListRow(context, R.drawable.ic_add, context.getString(R.string.personal_vpn_add))
                        .onClick { askPeerKey() },
                    Ui.matchWidth(),
                )
            },
            Ui.matchWidth(),
        )
        panel.addView(
            Ui.button(context, R.string.personal_vpn_refresh, Ui.Style.OUTLINE).apply {
                setOnClickListener { operate { it.inspect() } }
            },
            Ui.matchWidth(),
        )
    }

    private fun askStun() {
        if (!shown || working || PersonalVpnProcessHost.state.value.id != null) return
        val input = Ui.field(context, R.string.personal_vpn_stun_observers, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS).apply {
            isSingleLine = false
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minLines = 3
        }
        val before = screenEpoch
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.personal_vpn_stun)
                .setMessage(R.string.personal_vpn_stun_note)
                .setView(input)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (!shown || working || screenEpoch != before || PersonalVpnProcessHost.state.value.id != null) return@setPositiveButton
                    val targets = PersonalVpnProtectedEgressCompiler.parseAdditionalTargets(input.text.toString()).valueOrNull()
                    if (targets == null || targets.size !in 1..3 || targets.any { it.transport != PersonalVpnProtectedEgressCompiler.Transport.UDP }) {
                        host.toast(context.getString(R.string.personal_vpn_stun_failed))
                        return@setPositiveButton
                    }
                    working = true
                    drawRoster()
                    host.scope.launch {
                        try {
                            val result = withContext(Dispatchers.IO) {
                                if (!AppGraph.storageRecovery.acquirePersonalVpn()) {
                                    null
                                } else {
                                    try {
                                        val manager = context.getSystemService(ConnectivityManager::class.java)
                                        PersonalVpnPhysicalNetwork.select(manager, targets = targets)?.diagnoseStun(targets)
                                    } finally { AppGraph.storageRecovery.releasePersonalVpn() }
                                }
                            }
                            if (!shown || screenEpoch != before) return@launch
                            if (result == null) {
                                host.toast(context.getString(R.string.personal_vpn_stun_failed))
                            } else {
                                val label = when (result.mapping) {
                                    PersonalVpnStun.Mapping.NO_RESPONSE -> R.string.personal_vpn_stun_none
                                    PersonalVpnStun.Mapping.INSUFFICIENT_EVIDENCE -> R.string.personal_vpn_stun_insufficient
                                    PersonalVpnStun.Mapping.STABLE_IN_SAMPLE -> R.string.personal_vpn_stun_stable
                                    PersonalVpnStun.Mapping.DESTINATION_DEPENDENT -> R.string.personal_vpn_stun_different
                                }
                                val report = buildString {
                                    appendLine(context.getString(label))
                                    if (result.carrierRangeObserved) appendLine(context.getString(R.string.personal_vpn_stun_carrier))
                                    for (item in result.observations) {
                                        append(item.observer.address.hostAddress).append(':').append(item.observer.port).append(" → ")
                                        appendLine(item.mapped?.let { "${it.address.hostAddress}:${it.port}" } ?: "—")
                                    }
                                    appendLine(context.getString(R.string.personal_vpn_stun_not_endpoint))
                                }
                                Ui.secure(
                                    AlertDialog.Builder(context).setTitle(R.string.personal_vpn_stun)
                                        .setMessage(report).setPositiveButton(android.R.string.ok, null).show(),
                                )
                            }
                        } finally {
                            working = false
                            if (shown) drawRoster()
                        }
                    }
                }.show(),
        )
    }

    private fun importServerBundle(initialText: String? = null) {
        val expected = roster ?: return
        if (!shown || working || expected.peers.size != 1 || PersonalVpnProcessHost.state.value.id != null) return
        val before = screenEpoch
        val wire = Ui.field(context, R.string.personal_vpn_server_bundle_import, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS).apply {
            filters = arrayOf(InputFilter.LengthFilter(PersonalVpnServerBundle.MAX_TEXT))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            setText(initialText.orEmpty())
        }
        val password = Ui.field(context, R.string.personal_vpn_bundle_password, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD).apply {
            filters = arrayOf(InputFilter.LengthFilter(256))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        val fields = Ui.column(context, 8).apply {
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_server_bundle_note)))
            addView(wire, Ui.matchWidth())
            addView(password, Ui.matchWidth())
        }
        bundleDialog?.dismiss()
        bundleDialog = Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.personal_vpn_server_bundle_import)
                .setView(fields)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    if (!shown || working || screenEpoch != before || roster != expected) return@setPositiveButton
                    val text = wire.text.toString().trim()
                    val chars = CharArray(password.text.length) { password.text[it] }
                    wire.text.clear()
                    password.text.clear()
                    bundleJob?.cancel()
                    bundleJob = host.scope.launch {
                        val result = try {
                            withContext(Dispatchers.IO) { PersonalVpnServerBundle.open(text, chars, expected) }
                        } finally { chars.fill(' ') }
                        if (!shown || working || screenEpoch != before || roster != expected ||
                            PersonalVpnProcessHost.state.value.id != null
                        ) {
                            return@launch
                        }
                        val preview = result.valueOrNull()
                        if (preview == null) {
                            host.toast(context.getString(R.string.personal_vpn_bundle_failed))
                        } else {
                            askLabStart(preview)
                        }
                    }
                }.show().apply {
                    setOnDismissListener { wire.text.clear(); password.text.clear() }
                },
        )
    }

    private fun askLabStart(imported: PersonalVpnServerBundle.Preview? = null) {
        if (!shown || working || PersonalVpnProcessHost.state.value.id != null) return
        val port = Ui.field(context, R.string.personal_vpn_port, InputType.TYPE_CLASS_NUMBER).apply {
            setText(String.format(java.util.Locale.ROOT, "%d", imported?.assignment?.port ?: 51820)); isEnabled = imported == null
        }
        val dns = Ui.field(context, R.string.personal_vpn_dns).apply {
            setText(imported?.assignment?.dnsIpv4.orEmpty())
            isEnabled = imported == null
        }
        val wifi = PersonalVpnPhysicalNetwork.wifiAddress(context.getSystemService(ConnectivityManager::class.java))
        val lan = CheckBox(context).apply {
            text = context.getString(R.string.personal_vpn_lan_enable, wifi ?: "—")
            isEnabled = wifi != null
        }
        val targets = Ui.field(context, R.string.personal_vpn_targets, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS).apply {
            isSingleLine = false
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_MULTI_LINE or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS
            minLines = 3
        }
        val advertise = CheckBox(context).apply {
            text = context.getString(R.string.personal_vpn_owner_enable)
            isEnabled = wifi != null
        }
        val relay = CheckBox(context).apply {
            text = context.getString(R.string.personal_vpn_server_relay_enable)
        }
        val dual = CheckBox(context).apply {
            text = context.getString(R.string.personal_vpn_server_dual_enable)
            isEnabled = false
        }
        val persistent = CheckBox(context).apply {
            text = context.getString(R.string.personal_vpn_relay_persistent)
        }
        val brokerOrigin = Ui.field(context, R.string.personal_vpn_broker_origin, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI).apply {
            filters = arrayOf(InputFilter.LengthFilter(2048))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        val brokerToken = Ui.field(context, R.string.personal_vpn_owner_token, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD).apply {
            filters = arrayOf(InputFilter.LengthFilter(43))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        val recovery = Ui.field(
            context, R.string.personal_vpn_relay_recovery_token,
            InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD,
        ).apply {
            filters = arrayOf(InputFilter.LengthFilter(43))
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            isEnabled = false
        }
        persistent.isEnabled = false
        fun syncDual() {
            dual.isEnabled = wifi != null && lan.isChecked && relay.isChecked && !advertise.isChecked
            if (!dual.isEnabled) dual.isChecked = false
        }
        lan.setOnCheckedChangeListener { _, _ -> syncDual() }
        advertise.setOnCheckedChangeListener { _, _ -> syncDual() }
        relay.setOnCheckedChangeListener { _, checked ->
            syncDual()
            recovery.isEnabled = checked
            persistent.isEnabled = checked
            if (!checked) {
                recovery.text.clear()
                persistent.isChecked = false
            }
        }
        if (imported != null) {
            relay.isChecked = true
            relay.isEnabled = false
            advertise.isEnabled = false
            lan.isEnabled = wifi != null && wifi == imported.assignment.endpoint
            brokerOrigin.setText(imported.origin)
            // Keep the imported credentials in their Secret wrappers; never populate editable views.
            brokerToken.visibility = View.GONE
            recovery.visibility = View.GONE
            brokerOrigin.isEnabled = false
            brokerToken.isEnabled = false
            recovery.isEnabled = false
        }
        fun relayCredential(): Secret = imported?.capability ?: Secret(brokerToken.text.toString())
        val body = Ui.column(context, 12).apply {
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_lab_confirm)))
            addView(lan, Ui.matchWidth())
            addView(targets, Ui.matchWidth())
            addView(port, Ui.matchWidth())
            addView(dns, Ui.matchWidth())
            addView(advertise, Ui.matchWidth())
            addView(relay, Ui.matchWidth())
            addView(dual, Ui.matchWidth())
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_server_dual_note)))
            addView(persistent, Ui.matchWidth())
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_server_relay_note)))
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_owner_note)))
            addView(brokerOrigin, Ui.matchWidth())
            addView(brokerToken, Ui.matchWidth())
            addView(recovery, Ui.matchWidth())
            addView(
                PersonalVpnRelayDiagnostic.controls(
                    context, host.scope,
                    { brokerOrigin.text.toString().trim() }, ::relayCredential,
                    { shown && !working && relay.isChecked && !advertise.isChecked && PersonalVpnProcessHost.state.value.id == null },
                ),
                Ui.matchWidth(),
            )
        }
        bundleDialog?.dismiss()
        bundleDialog = Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.personal_vpn_lab_start)
                .setView(android.widget.ScrollView(context).apply { addView(body) })
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    val recoveryCredential = if (imported != null) {
                        imported.recovery
                    } else {
                        recovery.text.toString().takeIf { it.isNotEmpty() }?.let(::Secret)
                    }
                    recovery.text.clear()
                    if (!shown || working || (imported != null && !PersonalVpnServerBundle.matches(imported.assignment, roster))) {
                        brokerToken.text.clear(); return@setPositiveButton
                    }
                    val p = port.text.toString().toIntOrNull()
                    val broker = if (advertise.isChecked) {
                        PersonalVpnRunOwner.BrokerOptions(
                            brokerOrigin.text.toString().trim(), Secret(brokerToken.text.toString()),
                        )
                    } else {
                        null
                    }
                    val relayOptions = if (relay.isChecked) {
                        PersonalVpnRunOwner.RelayOptions(
                            brokerOrigin.text.toString().trim(), relayCredential(), persistent.isChecked,
                            recoveryCredential, dualIngress = dual.isChecked, assignment = imported?.assignment,
                        )
                    } else {
                        null
                    }
                    brokerToken.text.clear()
                    if ((relay.isChecked && (advertise.isChecked || (lan.isChecked != dual.isChecked))) || p == null ||
                        !PersonalVpnAndroidService.launch(
                            context, p, dns.text.toString().trim(), if (lan.isChecked) wifi else null,
                            targets.text.toString(), broker, relayOptions,
                        )
                    ) {
                        host.toast(context.getString(R.string.personal_vpn_lab_failed))
                    }
                }.show().apply {
                    setOnDismissListener { brokerToken.text.clear(); recovery.text.clear() }
                },
        )
    }

    private fun confirmAction(title: Int, message: String, action: () -> Unit) {
        if (!shown || working) return
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(title)
                .setMessage(message)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ -> if (shown && !working) action() }
                .show(),
        )
    }

    private fun askPeerKey() {
        if (!shown || working || roster == null) return
        val field = Ui.field(context, R.string.personal_vpn_public_key, InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS).apply {
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
        }
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.personal_vpn_add)
                .setMessage(R.string.personal_vpn_add_note)
                .setView(field)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(android.R.string.ok) { _, _ ->
                    val key = field.text.toString().trim()
                    if (shown && !working) {
                        confirmAction(
                            R.string.personal_vpn_add, context.getString(R.string.personal_vpn_confirm_key, key),
                        ) { operate { it.approveLocal(key) } }
                    }
                }.show(),
        )
    }

    private fun askAssignment(clientKey: String) {
        if (!shown || working) return
        val endpoint = Ui.field(context, R.string.personal_vpn_endpoint)
        val port = Ui.field(context, R.string.personal_vpn_port, InputType.TYPE_CLASS_NUMBER).apply {
            setText(String.format(java.util.Locale.ROOT, "%d", 51820))
        }
        val dns = Ui.field(context, R.string.personal_vpn_dns)
        val body = Ui.column(context, 12).apply {
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.personal_vpn_draft_note)))
            addView(endpoint, Ui.matchWidth())
            addView(port, Ui.matchWidth())
            addView(dns, Ui.matchWidth())
        }
        Ui.secure(
            AlertDialog.Builder(context)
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
                }.show(),
        )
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
                if (shown) {
                    drawRoster()
                    val wire = pendingBundle
                    pendingBundle = null
                    if (wire != null) {
                        if (roster?.peers?.size == 1 && PersonalVpnProcessHost.state.value.id == null) {
                            importServerBundle(wire)
                        } else {
                            host.toast(context.getString(R.string.personal_vpn_bundle_failed))
                        }
                    }
                }
            }
        }
    }

    private fun operate(action: (PersonalVpnManagement) -> Outcome<PersonalVpnRoster?>) {
        if (!shown || working) return
        val manager = host.graph?.personalVpn
        if (manager == null) {
            problemText = context.getString(R.string.personal_vpn_unavailable)
            pendingBundle = null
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

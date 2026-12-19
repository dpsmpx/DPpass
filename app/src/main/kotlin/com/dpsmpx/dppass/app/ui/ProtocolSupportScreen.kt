package com.dpsmpx.dppass.app.ui

import android.view.View
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.TunnelStatus
import com.dpsmpx.dppass.engine.ProtocolAvailability
import com.dpsmpx.dppass.engine.ProtocolSupportCatalog
import com.dpsmpx.dppass.engine.UdpSupport
import com.dpsmpx.dppass.engine.XrayUdpMode

internal fun XrayUdpMode.hintResource(): Int = when (this) {
    XrayUdpMode.SERVER_DEPENDENT -> R.string.server_udp_dependent
    XrayUdpMode.SOCKS_ASSOCIATE -> R.string.server_udp_associate
    XrayUdpMode.TCP_ONLY -> R.string.server_udp_none
    XrayUdpMode.VISION_NO_443 -> R.string.server_udp_vision
    XrayUdpMode.VISION_ALLOW_443 -> R.string.server_udp_vision_443
    XrayUdpMode.UNAVAILABLE -> R.string.server_udp_unavailable
}

/** B1: одинаковая матрица реализации для Android и Desktop. */
class ProtocolSupportScreen(host: Host) : SubScreen(host, R.string.protocol_support_title) {
    override fun content(): View = Ui.column(context, 12).apply {
        addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.protocol_support_note)))
        for (row in ProtocolSupportCatalog.rows) {
            addView(
                Ui.card(context, 8).apply {
                    addView(Ui.text(context, R.style.Text_DPpass_Headline, row.name))
                    val status = when (row.availability) {
                        ProtocolAvailability.PARTIAL -> R.string.protocol_support_partial
                        ProtocolAvailability.UNAVAILABLE -> R.string.protocol_support_unavailable
                    }
                    val udp = when (row.udp) {
                        UdpSupport.CAPABLE -> R.string.protocol_support_udp_capable
                        UdpSupport.CONDITIONAL -> R.string.protocol_support_udp_conditional
                        UdpSupport.TCP_ONLY -> R.string.protocol_support_udp_tcp_only
                        UdpSupport.UNAVAILABLE -> R.string.protocol_support_unavailable
                    }
                    val formats = row.imports.joinToString(", ") { it.label }.ifEmpty {
                        context.getString(R.string.protocol_support_unavailable)
                    }
                    addView(
                        Ui.text(
                            context, R.style.Text_DPpass_Secondary,
                            context.getString(R.string.protocol_support_engine_value, context.getString(status)),
                        ),
                    )
                    addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.protocol_support_import_value, formats)))
                    addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(R.string.protocol_support_udp_value, context.getString(udp))))
                },
                Ui.matchWidth(),
            )
        }
    }

    override fun render(status: TunnelStatus) = Unit
}

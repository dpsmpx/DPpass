package com.dpsmpx.dppass.desktop.ui

import com.dpsmpx.dppass.connection.LocalProxyOffer
import com.dpsmpx.dppass.connection.UsageAlert
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.desktop.BlockReason
import com.dpsmpx.dppass.desktop.DesktopGraph
import com.dpsmpx.dppass.desktop.DesktopPrefs
import com.dpsmpx.dppass.desktop.DesktopSession
import com.dpsmpx.dppass.desktop.ServerNotice
import com.dpsmpx.dppass.desktop.SessionStatus
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Safe
import java.awt.BorderLayout
import java.awt.Component
import java.awt.FlowLayout
import javax.swing.BoxLayout
import javax.swing.JPanel
import javax.swing.Timer

/**
 * «Подключение»: кнопка питания, состояние, сервер, время и трафик сеанса,
 * причина отказа; сбой выбранного сервера (D-58, D-78) — вопрос с кнопками
 * «Перейти» и «Остаться» или сообщение об автопереключении. Туннель не
 * поднять (нет прав на туннель — `CAP_NET_ADMIN` на Linux, администратора
 * на Windows, D-97; TUN не открылся) — «Подключиться без VPN» (D-95):
 * только по нажатию.
 *
 * Туннель стоит без соединения (D-115) — кнопка питания включена, а над ней
 * «Заблокировано — нет сети» или «нет связи с сервером»: весь трафик
 * заблокирован, пока DPpass восстанавливает соединение тем же сервером;
 * нажатие — «Отключить». Не восстановилось — «Перейти на …» (если есть
 * замена), «Перезапустить подключение» и «Подождать».
 */
class ConnectPanel(
    private val graph: DesktopGraph,
    private val session: DesktopSession,
    private val prefs: DesktopPrefs,
    private val import: () -> Unit,
) : JPanel(BorderLayout()) {
    private val power = PowerButton(::toggle)
    private val state = Widgets.title("Отключено")
    private val server = Widgets.caption()
    private val details = Widgets.caption()

    /** Учёт трафика (D-92): сегодня и за период; подробно и настройки — по кнопке. */
    private val usage = Widgets.caption()
    private val usageAlert = Widgets.Banner(error = false)
    private val usageAlertButtons = JPanel(FlowLayout(FlowLayout.CENTER, Widgets.STEP * 2, 0)).apply {
        isOpaque = false
        isVisible = false
        add(Widgets.button("Понятно") { session.dismissUsageAlert() })
    }
    private val reason = Widgets.Banner(error = true)

    /** Без VPN (D-95): адрес прокси для программ — режим включён или подключено через него. */
    private val local = Widgets.caption()
    private val localOffer = JPanel(FlowLayout(FlowLayout.CENTER, Widgets.STEP * 2, 0)).apply {
        isOpaque = false
        isVisible = false
        add(Widgets.button("Подключиться без VPN") { connectWithoutVpn() })
    }
    private val rights = Widgets.Banner(error = false)
    private val offerText = Widgets.Banner(error = false)
    private val offerButtons = JPanel(FlowLayout(FlowLayout.CENTER, Widgets.STEP * 2, 0)).apply {
        isOpaque = false
        isVisible = false
    }
    private var last: SessionStatus = SessionStatus.Disconnected

    /** Права на туннель за время процесса не меняются (D-74, D-97): спросить систему один раз. */
    private val tunnelAllowed = graph.host.tunnelAllowed()

    private val ticker = Timer(TICK_MILLIS) { renderDetails() }

    init {
        background = Theme.palette.bg
        border = Widgets.pad(6)
        val column = JPanel().apply {
            isOpaque = false
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
        }
        fun center(c: javax.swing.JComponent) = c.also { it.alignmentX = Component.CENTER_ALIGNMENT }
        column.add(center(rights))
        column.add(javax.swing.Box.createVerticalStrut(Widgets.STEP))
        column.add(center(offerText))
        column.add(center(offerButtons))
        column.add(center(usageAlert))
        column.add(center(usageAlertButtons))
        column.add(javax.swing.Box.createVerticalGlue())
        column.add(center(power))
        column.add(javax.swing.Box.createVerticalStrut(Widgets.STEP * 4))
        column.add(center(state))
        column.add(javax.swing.Box.createVerticalStrut(Widgets.STEP))
        column.add(center(server))
        column.add(center(details))
        column.add(center(usage))
        column.add(center(local))
        column.add(javax.swing.Box.createVerticalStrut(Widgets.STEP * 4))
        column.add(center(reason))
        column.add(center(localOffer))
        column.add(javax.swing.Box.createVerticalGlue())
        add(column, BorderLayout.CENTER)
        val actions = JPanel(FlowLayout(FlowLayout.CENTER, Widgets.STEP * 2, 0)).apply {
            isOpaque = false
            add(Widgets.button("Импорт из буфера обмена…") { import() })
            add(Widgets.button("Трафик через сервер…") { UsageDialog.show(this@ConnectPanel, graph.core.usage).also { renderDetails() } })
            add(Widgets.button("Без VPN…") { LocalProxyDialog.show(this@ConnectPanel, graph.core, session::reconnectIfConnected) { render(last) } })
        }
        add(actions, BorderLayout.SOUTH)
        val problems = buildList {
            if (!tunnelAllowed) add(graph.host.tunnelRefusal)
            graph.host.absent?.let(::add)
            graph.problems.forEach { add(Widgets.describe(it)) }
        }
        rights.show(problems.joinToString("\n\n").ifEmpty { null })
        ticker.start()
        render(SessionStatus.Disconnected)
    }

    fun render(s: SessionStatus) {
        last = s
        val p = Theme.palette
        val (fill, ring, title) = when (s) {
            SessionStatus.Disconnected -> Triple(p.surfaceVariant, p.outline, "Отключено")
            is SessionStatus.Connecting -> Triple(p.primaryContainer, p.primary, "Подключаю…")
            is SessionStatus.Connected -> Triple(p.successContainer, p.success, "Подключено")
            SessionStatus.Disconnecting -> Triple(p.surfaceVariant, p.primary, "Отключаю…")
            is SessionStatus.CleanupRequired -> Triple(p.errorContainer, p.error, "Остановка не подтверждена")
            is SessionStatus.Failed -> Triple(p.errorContainer, p.error, "Не подключилось")
            is SessionStatus.Blocked -> Triple(p.errorContainer, p.error, blockedTitle(s.why))
        }
        power.fill = fill
        power.ring = ring
        val cleanup = s as? SessionStatus.CleanupRequired
        power.isEnabled = s !is SessionStatus.Disconnecting && cleanup?.restartRequired != true
        state.text = title
        reason.show(cleanup?.message ?: ((s as? SessionStatus.Failed)?.reason ?: (s as? SessionStatus.Blocked)?.reason)?.let(Widgets::describe))
        val settings = graph.core.localProxy.current().valueOrNull()
        val on = settings?.enabled == true
        // Предложить без VPN (D-95): туннель не поднялся — или его заведомо не поднять (нет прав на туннель).
        val failed = (s as? SessionStatus.Failed)?.reason
        localOffer.isVisible = cleanup == null && ((failed != null && LocalProxyOffer.applies(failed, on)) || (!on && !tunnelAllowed))
        local.text = LocalProxyDialog.line(settings, session.localProxy.value) ?: " "
        renderDetails()
    }

    /** «Подключиться без VPN» (D-95): нажатие — согласие; режим включается и сразу подключает. */
    private fun connectWithoutVpn() {
        when (val r = graph.core.localProxy.setEnabled(true)) {
            is Outcome.Failure -> reason.show("Настройки прокси не подтверждены. ${r.errors.first().message}")
            is Outcome.Success -> {
                r.diagnostics.forEach(graph.core.log::diagnostic)
                graph.core.log.info("local_proxy_switched", "enabled" to true, "from" to Safe("offer"))
                session.connect(prefs.selectedServer)
                render(last)
            }
        }
    }

    /** Порог мобильной сети пройден (D-92): полоса до «Понятно». */
    fun renderUsageAlert(a: UsageAlert?) {
        usageAlert.show(a?.let { "${UsageText.ALERT_TITLE}. ${UsageText.alert(it)}" })
        usageAlertButtons.isVisible = a != null
        revalidate()
        repaint()
    }

    /** Сбой выбранного сервера (D-58): вопрос — с ответами; сообщение об автопереключении — с «Понятно». */
    fun renderNotice(n: ServerNotice?) {
        offerButtons.removeAll()
        if (n == null) {
            offerText.show(null)
            offerButtons.isVisible = false
            return
        }
        val why = n.reason.message
        if (n.unreachable) {
            // Соединение не восстановилось (D-115): сервер не меняется сам — только по нажатию.
            offerText.show(
                "Нет соединения с сервером «${n.from.name}»: $why\n\n" +
                    "Весь трафик заблокирован — мимо VPN ничего не уходит. DPpass пробует снова раз в минуту; сервер сам не сменится.",
            )
            n.to?.let { to -> offerButtons.add(Widgets.button("Перейти на «${to.name}»") { session.acceptSwitch() }) }
            offerButtons.add(Widgets.button("Перезапустить подключение") { session.restartConnection() })
            offerButtons.add(Widgets.button("Подождать") { if (n.asked) session.keepServer() else session.dismissNotice() })
        } else if (n.asked) {
            offerText.show(
                "Сервер «${n.from.name}» перестал отвечать: $why\n\n" +
                    "Перейти на «${n.to?.name}»? Пока ответа нет, DPpass переподключается к «${n.from.name}».",
            )
            offerButtons.add(Widgets.button("Перейти на «${n.to?.name}»") { session.acceptSwitch() })
            offerButtons.add(Widgets.button("Остаться") { session.keepServer() })
        } else {
            offerText.show("DPpass перешёл с «${n.from.name}» на «${n.to?.name}» (автопереключение): $why")
            offerButtons.add(Widgets.button("Понятно") { session.dismissNotice() })
        }
        offerButtons.isVisible = true
        revalidate()
        repaint()
    }

    private fun renderDetails() {
        val s = last
        server.text = when (s) {
            is SessionStatus.Connected -> "Сервер: ${s.server}"
            is SessionStatus.Connecting -> s.server?.let { "Пробую: $it" } ?: "Готовлю туннель"
            is SessionStatus.Blocked -> "Сервер: ${s.server}"
            else -> relayName()?.let { "Через устройство раздачи: $it" } ?: ("Сервер: " + (selectedName() ?: "авто — лучший по плану"))
        }
        details.text = when (s) {
            is SessionStatus.Connected -> {
                val t = session.traffic()
                val since = Format.duration(Clock.SYSTEM.nowMillis() - s.sinceMillis)
                if (t == null) since else "$since · ↑ ${Format.bytes(t.uplinkBytes)} · ↓ ${Format.bytes(t.downlinkBytes)}"
            }
            is SessionStatus.Blocked -> blockedDetails(s)
            else -> " "
        }
        usage.text = UsageText.line(graph.core.usage.summary())
    }

    /** Выбранное устройство раздачи (D-85): подключение пойдёт только через него. */
    private fun relayName(): String? = prefs.selectedRelay?.let { graph.core.relays.find(it)?.name ?: "выбранное устройство недоступно" }

    private fun selectedName(): String? {
        val id = prefs.selectedServer ?: return null
        return graph.core.activation.state.activeConfig?.profiles?.firstOrNull { it.id == id }?.name
    }

    private fun toggle() {
        when (last) {
            is SessionStatus.Connected, is SessionStatus.Connecting, is SessionStatus.Blocked -> session.disconnect()
            is SessionStatus.CleanupRequired -> session.disconnect()
            SessionStatus.Disconnecting -> Unit
            else -> session.connect(prefs.selectedServer)
        }
    }

    private companion object {
        const val TICK_MILLIS = 1000

        /** Заголовок над кнопкой, пока туннель стоит без соединения (D-115). */
        fun blockedTitle(why: BlockReason): String = when (why) {
            BlockReason.NO_NETWORK -> "Заблокировано — нет сети"
            BlockReason.RECONNECTING -> "Заблокировано — восстанавливаю"
            BlockReason.UNREACHABLE -> "Заблокировано — нет связи с сервером"
        }

        fun blockedDetails(s: SessionStatus.Blocked): String = when (s.why) {
            BlockReason.NO_NETWORK -> "Весь трафик заблокирован, пока сеть не вернётся"
            BlockReason.RECONNECTING -> if (s.attempts == 0) "Соединяюсь с тем же сервером…" else "Соединяюсь снова (неудачных попыток: ${s.attempts})…"
            BlockReason.UNREACHABLE -> "Весь трафик заблокирован · неудачных попыток: ${s.attempts}"
        }
    }
}

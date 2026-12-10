package com.dpsmpx.dppass.desktop.ui

import com.dpsmpx.dppass.connection.ServiceAutomaticState
import com.dpsmpx.dppass.connection.ServiceFirewallController
import com.dpsmpx.dppass.connection.ServiceFirewallStatus
import com.dpsmpx.dppass.connection.ServiceProbeBatch
import com.dpsmpx.dppass.connection.ServiceProbeBatchStatus
import com.dpsmpx.dppass.connection.ServiceProbeChoice
import com.dpsmpx.dppass.connection.ServiceProbeController
import com.dpsmpx.dppass.connection.ServiceProbeRequestResult
import com.dpsmpx.dppass.connection.ServiceProbeRequestStatus
import com.dpsmpx.dppass.connection.ServiceProfileEditor
import com.dpsmpx.dppass.connection.ServiceProfileState
import com.dpsmpx.dppass.connection.ServiceProfiles
import com.dpsmpx.dppass.connection.ServiceRouteApplyStatus
import com.dpsmpx.dppass.connection.ServiceRouteChoice
import com.dpsmpx.dppass.connection.ServiceSelectorText
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.ServiceFirewallScope
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceStrategy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.awt.Component
import java.util.concurrent.atomic.AtomicBoolean
import javax.swing.BoxLayout
import javax.swing.JButton
import javax.swing.JCheckBox
import javax.swing.JComboBox
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JSpinner
import javax.swing.JTextArea
import javax.swing.JTextField
import javax.swing.SpinnerNumberModel
import javax.swing.WindowConstants

/** Saved intent and explicit apply to a confirmed ordinary session. */
class ServiceProfilesDialog(
    private val parent: Component,
    private val service: ServiceProfiles,
    private val scope: CoroutineScope,
    private val firewall: ServiceFirewallController,
    private val probes: ServiceProbeController,
    private val candidateNames: () -> Map<ProfileId, String>,
) {
    private val editor = ServiceProfileEditor(service)
    private var busy = false

    fun show() {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val (result, live, automatic) = withContext(Dispatchers.IO) {
                Triple(service.state(), firewall.current()?.status()?.valueOrNull(), probes.automaticState())
            }
            busy = false
            when (result) {
                is Outcome.Failure -> error(result.errors.first().message)
                is Outcome.Success -> menu(result.value, live, automatic)
            }
        }
    }

    private fun save(action: () -> Outcome<ServiceProfileState>) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val result = withContext(Dispatchers.IO) { action().also { probes.reconcileRoutes() } }
            busy = false
            if (result is Outcome.Failure) error(result.errors.first().message)
            show()
        }
    }

    private fun applyFirewall(s: ServiceProfileState) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val result = withContext(Dispatchers.IO) { firewall.applyCurrent(s.revision) }
            busy = false
            if (result is Outcome.Failure) error(result.errors.first().message)
            show()
        }
    }

    private fun firewallStatus(s: ServiceProfileState, live: ServiceFirewallStatus?): String {
        val absent = if (s.firewallEnabled) {
            "Нет подтверждённой сессии. Правила будут проверены при следующем обычном подключении."
        } else {
            "Нет подтверждённой сессии фаервола."
        }
        val current = live ?: return absent
        val applied = current.acknowledged ?: return absent
        val area = if (applied.scope == ServiceFirewallScope.TUN_IP) "IP в TUN" else "назначение локального прокси"
        val status = if (current.synchronizedWithSaved && current.savedRevision == s.revision) {
            "Сохранённая ревизия применена."
        } else {
            "Есть неприменённые изменения."
        }
        return "Область: $area; правил: ${applied.ruleCount}; применённая ревизия: ${current.appliedSavedRevision}. $status"
    }

    private fun chooseProbe(s: ServiceProfileState, compare: Boolean = false) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val choices = withContext(Dispatchers.IO) { probes.choices(s.revision) }
            busy = false
            if (choices.isEmpty()) {
                JOptionPane.showMessageDialog(parent, PROBE_UNAVAILABLE, "Проба сервиса", JOptionPane.INFORMATION_MESSAGE)
                show()
                return@launch
            }
            val i = choose(
                "Проба сервиса", choices.map { "${it.groupName} · ${it.host}" },
                "Выберите явно настроенный точный домен.",
            )
            if (i < 0) return@launch
            val choice = choices[i]
            if (compare) {
                showComparison(choice)
                return@launch
            }
            chooseCandidate(choice)
        }
    }

    private fun chooseCandidate(choice: ServiceProbeChoice) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val (options, names, batch) = withContext(Dispatchers.IO) {
                Triple(listOf(choice) + probes.alternatives(choice), candidateNames(), probes.prepareBatch(choice))
            }
            busy = false
            val labels = options.mapIndexed { i, option ->
                (names[option.candidate] ?: option.candidate.value) + if (i == 0) " (текущий)" else ""
            } + if (batch != null) listOf("Измерить все подготовленные серверы") else emptyList()
            val selected = if (labels.size == 1) {
                0
            } else {
                choose(
                    "Сервер для пробы", labels,
                    "Выберите сервер или серию измерений. Действующее подключение не изменится.",
                )
            }
            if (selected < 0) return@launch
            if (selected == options.size && batch != null) {
                reviewBatch(batch, names)
                return@launch
            }
            val option = options[selected]
            val name = names[option.candidate] ?: option.candidate.value
            if (confirm(
                    "Один HTTPS HEAD-запрос к ${option.host}:443 через «$name»? До 10 секунд и 16 КиБ TLS-потока. " +
                        "DNS и накладные расходы туннеля не включены. Штатные DIRECT/BLOCK не обходятся; основное подключение не изменится.",
                )
            ) {
                runProbe(option)
            }
        }
    }

    private fun reviewBatch(batch: ServiceProbeBatch, names: Map<ProfileId, String>) {
        val listed = batch.candidates.joinToString("\n") { "• " + (names[it] ?: it.value) }
        val message = "По одному HTTPS HEAD-запросу к ${batch.host}:443 через перечисленные серверы. " +
            "Не более ${batch.maxStreamBytes / 1024} КиБ TLS-потока и ${batch.maxIoMillis / 1000} секунд I/O; DNS и накладные расходы не включены. " +
            "Общий часовой лимит действует. Без изменения основного подключения.\n\n$listed"
        if (confirm(message)) runBatch(batch, names)
    }

    private fun runBatch(batch: ServiceProbeBatch, names: Map<ProfileId, String>) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val stop = AtomicBoolean(false)
            val total = batch.candidates.size
            val progressText = JLabel("Обработано 0 из $total")
            val cancel = JButton("Остановить после текущей пробы")
            val pane = JOptionPane(
                progressText, JOptionPane.INFORMATION_MESSAGE, JOptionPane.DEFAULT_OPTION,
                null, arrayOf(cancel), cancel,
            )
            val progress = pane.createDialog(parent, "Серия сервисных проб").apply {
                isModal = false
                defaultCloseOperation = WindowConstants.DO_NOTHING_ON_CLOSE
            }
            cancel.addActionListener {
                stop.set(true)
                cancel.isEnabled = false
                progressText.text = "Остановка после текущей пробы…"
            }
            progress.isVisible = true
            var completed = 0
            val result = try {
                withContext(Dispatchers.IO) {
                    probes.runBatch(batch, stop::get) {
                        withContext(Edt) {
                            completed++
                            if (!stop.get()) progressText.text = "Обработано $completed из $total"
                        }
                    }
                }
            } finally {
                progress.dispose()
                busy = false
            }
            val status = when (result.status) {
                ServiceProbeBatchStatus.COMPLETED -> "Серия завершена."
                ServiceProbeBatchStatus.CANCELLED -> "Серия остановлена."
                ServiceProbeBatchStatus.STALE -> "Сеть, сессия или профиль изменились. Серия остановлена."
                ServiceProbeBatchStatus.BUSY -> "Другая проба уже выполняется."
            }
            val rows = result.rows.map { (names[it.candidate] ?: it.candidate.value) + ": " + probeMessage(it.result) }
            JOptionPane.showMessageDialog(
                parent, (listOf(status) + rows).joinToString("\n\n"),
                "Серия сервисных проб", JOptionPane.INFORMATION_MESSAGE,
            )
            show()
        }
    }

    private fun showComparison(choice: ServiceProbeChoice) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val (comparison, names, route) = withContext(Dispatchers.IO) {
                Triple(probes.compare(choice), candidateNames(), probes.prepareRoute(choice))
            }
            busy = false
            val rows = comparison.candidates.map { row ->
                val name = names[row.profileId] ?: row.profileId.value
                "$name: ${row.samples} замеров, медиана ${row.medianMillis} мс, диапазон ${row.minMillis}–${row.maxMillis} мс" +
                    if (row.incumbent) " (текущий)" else ""
            }
            val advice = comparison.suggested?.let {
                "По HTTPS-задержке стоит проверить сервер «${names[it] ?: it.value}». Подключение не изменено."
            } ?: "Достаточного преимущества не подтверждено; переключение не предлагается."
            val note = "Только успешные HTTPS-ответы за последние 30 минут или меньше, в той же наблюдаемой сети и конфигурации. " +
                "Сделайте замеры, вручную смените сервер и повторите. Это не скорость, игровой пинг или вероятность успеха."
            val message = (listOf(choice.host, note) + rows.ifEmpty { listOf("Нет свежих замеров.") } + advice).joinToString("\n\n")
            if (route == null) {
                JOptionPane.showMessageDialog(parent, message, "Сравнение сервисных задержек", JOptionPane.INFORMATION_MESSAGE)
                show()
            } else {
                val selected = JOptionPane.showOptionDialog(
                    parent, message, "Сравнение сервисных задержек",
                    JOptionPane.DEFAULT_OPTION, JOptionPane.INFORMATION_MESSAGE, null,
                    arrayOf("Закрыть", "Временно применить"), "Закрыть",
                )
                if (selected == 1) reviewRoute(route, names[route.candidate] ?: route.candidate.value) else show()
            }
        }
    }

    private fun reviewRoute(route: ServiceRouteChoice, name: String) {
        if (busy) return
        if (!confirm(
                "Временно направлять новые TLS TCP/443 соединения к ${route.host} через «$name» до ${(route.maxMillis + 999) / 1000} сек? " +
                    "Только точное доменное назначение с совпадающим TLS SNI. DIRECT/BLOCK имеют приоритет. Существующие потоки и основной сервер не меняются.",
            )
        ) {
            return
        }
        busy = true
        scope.launch(Edt) {
            val result = withContext(Dispatchers.IO) { probes.applyRoute(route) }
            busy = false
            val message = when (result.status) {
                ServiceRouteApplyStatus.APPLIED -> "Временное правило принято ядром до ${(result.ttlMillis + 999) / 1000} сек. " +
                    "Оно действует только на новые подходящие потоки."
                ServiceRouteApplyStatus.STALE -> "Рекомендация устарела. Повторите сравнение."
                ServiceRouteApplyStatus.BUSY -> "Достигнут лимит правил или ожидается снятие."
                ServiceRouteApplyStatus.UNAVAILABLE -> "Ядро не подтвердило временный маршрут."
            }
            JOptionPane.showMessageDialog(parent, message, "Временные маршруты", JOptionPane.INFORMATION_MESSAGE)
            show()
        }
    }

    private fun showRoutes() {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val (routes, names) = withContext(Dispatchers.IO) { probes.routeStatuses() to candidateNames() }
            busy = false
            val rows = routes.map {
                "${it.host} → ${names[it.candidate] ?: it.candidate.value}, до ${(it.remainingMillis + 999) / 1000} сек" +
                    (if (it.automatic) " · автоматически" else "") +
                    (if (it.removalPending) " · снятие не подтверждено" else "")
            }
            val message = rows.ifEmpty { listOf("Нет временных маршрутов.") }.joinToString("\n\n")
            if (routes.isEmpty()) {
                JOptionPane.showMessageDialog(parent, message, "Временные маршруты", JOptionPane.INFORMATION_MESSAGE)
                show()
                return@launch
            }
            val selected = JOptionPane.showOptionDialog(
                parent, message, "Временные маршруты",
                JOptionPane.DEFAULT_OPTION, JOptionPane.INFORMATION_MESSAGE, null,
                arrayOf("Закрыть", "Вернуть базовые маршруты"), "Закрыть",
            )
            if (selected == 1) {
                busy = true
                val ok = withContext(Dispatchers.IO) { probes.clearRoutes() }
                busy = false
                if (!ok) {
                    JOptionPane.showMessageDialog(parent, "Снятие не подтверждено; правила истекут по нативному сроку.")
                } else {
                    JOptionPane.showMessageDialog(
                        parent,
                        "Базовые маршруты восстановлены. Автоадаптация приостановлена до повторного согласия или перезапуска процесса.",
                    )
                }
            }
            show()
        }
    }

    private fun runProbe(choice: ServiceProbeChoice) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val result = withContext(Dispatchers.IO) { probes.run(choice) }
            busy = false
            val message = probeMessage(result)
            JOptionPane.showMessageDialog(parent, message, "Проба сервиса", JOptionPane.INFORMATION_MESSAGE)
            show()
        }
    }

    private fun probeMessage(result: ServiceProbeRequestResult): String = when (result.status) {
        ServiceProbeRequestStatus.RECORDED ->
            "Подтверждённый HTTPS-ответ: ${result.elapsedMillis} мс, ${result.streamBytes} байт TLS. " +
                "Наблюдение записано локально."
        ServiceProbeRequestStatus.LIMIT -> "Лимит проб, интервал или активная резервация. Повторите позднее."
        ServiceProbeRequestStatus.BUSY -> "Другая проба уже выполняется."
        ServiceProbeRequestStatus.STALE -> "Сеть, сессия или профиль изменились. Выберите назначение заново."
        ServiceProbeRequestStatus.UNAVAILABLE -> PROBE_UNAVAILABLE
        ServiceProbeRequestStatus.UNVERIFIED -> "Подтверждённого результата нет. Рейтинг сервера не изменён."
    }

    private fun menu(s: ServiceProfileState, live: ServiceFirewallStatus?, automatic: ServiceAutomaticState) {
        val active = editor.active(s) ?: return
        val actions = mutableListOf<Pair<String, () -> Unit>>()
        actions += (if (s.firewallEnabled) "Выключить фаервол" else "Включить фаервол") to {
            val message = if (s.firewallEnabled) {
                "Сохранить отключение? Действующие правила сохранятся до явного применения или остановки."
            } else {
                "Включить для обычных подключений? Несовместимые правила остановят подключение. " +
                    "Для уже работающего сеанса без фаервола нужно переподключение."
            }
            if (confirm(message)) {
                save { editor.firewall(s, !s.firewallEnabled) }
            }
        }
        if (live?.acknowledged != null && (!live.synchronizedWithSaved || live.savedRevision != s.revision)) {
            actions += "Применить сохранённые правила сейчас" to {
                if (confirm("Применить сохранённую ревизию? Совпавшие активные потоки могут быть прерваны.")) applyFirewall(s)
            }
        }
        actions += "Выбрать профиль" to {
            val labels = s.profiles.map { "• " + it.name }
            val selected = choose("Профиль", labels)
            if (selected >= 0) save { editor.select(s, s.profiles[selected].id) }
        }
        if (s.profiles.size < com.dpsmpx.dppass.connection.ServiceProfileCodec.MAX_PROFILES) {
            actions += "Создать профиль" to { name("Создать профиль", "")?.let { save { editor.create(s, it) } } }
            actions += "Создать без активации" to {
                if (confirm(PREPARE_PROFILE)) {
                    name("Создать без активации", "")?.let { save { editor.create(s, it, select = false) } }
                }
            }
            actions += "Копировать профиль" to {
                val i = choose("Исходный профиль", s.profiles.map { it.name })
                if (i >= 0 && confirm(
                        "Создать независимую копию правил и групп? Текущий профиль останется выбранным. " +
                            "Наблюдения будут сброшены, автоматическая адаптация отключена.",
                    )
                ) {
                    name("Копировать профиль", "")?.let { save { editor.duplicate(s, s.profiles[i].id, it) } }
                }
            }
        }
        actions += "Переименовать профиль" to { name("Переименовать профиль", active.name)?.let { save { editor.rename(s, it) } } }
        if (s.profiles.size > 1) {
            actions += "Удалить профиль" to {
                if (confirm("Удалить текущий профиль?")) save { editor.remove(s) }
            }
        }
        val inactive = s.profiles.filterNot { it.id == s.activeId }
        if (inactive.isNotEmpty()) {
            actions += "Редактировать неактивный профиль" to {
                val i = choose("Редактировать неактивный профиль", inactive.map { it.name })
                if (i >= 0) editInactive(s, inactive[i].id)
            }
            actions += "Переименовать неактивный профиль" to {
                val i = choose("Переименовать неактивный профиль", inactive.map { it.name })
                if (i >= 0 && confirm(PREPARE_PROFILE)) {
                    name("Название профиля", inactive[i].name)?.let { save { editor.rename(s, inactive[i].id, it) } }
                }
            }
            actions += "Удалить неактивный профиль" to {
                val i = choose("Удалить неактивный профиль", inactive.mapIndexed { n, p -> "${n + 1}. ${p.name}" })
                if (i >= 0 && confirm(
                        "Удалить «${inactive[i].name}»? Текущий профиль останется выбранным. " +
                            "Наблюдения будут сброшены, автоматическая адаптация отключена.",
                    )
                ) {
                    save { editor.removeInactive(s, inactive[i].id) }
                }
            }
        }
        actions += "Срок хранения наблюдений" to {
            val minutes = listOf(1L, 60L, 1440L, 4320L, 10080L, 20160L, 43200L)
            val labels = minutes.map { "$it мин" + if (it * 60_000L == active.observationWindowMillis) " (текущий)" else "" }
            val i = choose("Срок хранения наблюдений", labels, "Окно локальных агрегатов, не интервал сетевых проб.")
            if (i >= 0 && minutes[i] * 60_000L != active.observationWindowMillis &&
                confirm("Изменить срок хранения? Наблюдения будут сброшены, автоматическая адаптация отключена.")
            ) {
                save { editor.observationWindow(s, minutes[i] * 60_000L) }
            }
        }
        actions += (if (s.learningEnabled) "Выключить обучение" else "Включить обучение") to {
            if (s.learningEnabled || confirm(LEARNING)) save { editor.learning(s, !s.learningEnabled) }
        }
        if (s.learningEnabled) {
            actions += (if (s.alternativeProbesEnabled) "Выключить пробы альтернатив" else "Разрешить пробы альтернатив") to {
                if (s.alternativeProbesEnabled || confirm(
                        "При следующем обычном локальном подключении подготовить до четырёх допустимых альтернатив? " +
                            "Сетевой запрос будет только после выбора сервера и назначения. Без второго ядра и смены текущего сервера.",
                    )
                ) {
                    save { editor.alternatives(s, !s.alternativeProbesEnabled) }
                }
            }
            if (s.alternativeProbesEnabled) {
                val status = when (automatic) {
                    ServiceAutomaticState.OFF -> "Автоадаптация: выключена (включить)"
                    ServiceAutomaticState.PAUSED -> "Автоадаптация: приостановлена (выключить)"
                    ServiceAutomaticState.WAITING_FOR_LOCAL_SESSION -> "Автоадаптация: ждёт локальную сессию (выключить)"
                    ServiceAutomaticState.ENABLED -> "Автоадаптация: разрешена (выключить)"
                }
                actions += status to {
                    if (s.automaticAdaptationEnabled || confirm(
                            "Разрешить автоматические HTTPS HEAD-пробы только явно настроенных точных доменов LOW_LATENCY " +
                                "и временные маршруты при подтверждённом преимуществе? Одна пара серверов за час, по пять проб на каждый, " +
                                "не чаще одного запроса за 30 секунд. До 160 КиБ TLS-потока автоматических проб в час, общий лимит с ручными — 192 КиБ; " +
                                "DNS и накладные расходы не включены. Только обычный локальный Xray. Новые подходящие TLS TCP/443 потоки " +
                                "могут направляться через альтернативу до 5 минут. Основной сервер и DIRECT/BLOCK не меняются. " +
                                "Правка профиля отзывает согласие.",
                        )
                    ) {
                        save { editor.automatic(s, !s.automaticAdaptationEnabled) }
                    }
                }
            }
            actions += "Наблюдения и предложения" to { learningReview(s) }
            actions += "Обнаружение сервисов" to { discovery(s) }
            actions += "Проба сервиса" to { chooseProbe(s) }
            actions += "Сравнение сервисных задержек" to { chooseProbe(s, compare = true) }
        }
        actions += "Временные маршруты" to { showRoutes() }
        actions += "Сбросить наблюдения" to {
            if (confirm("Удалить локальные агрегаты обучения и результаты проб?")) {
                busy = true
                scope.launch(Edt) {
                    withContext(Dispatchers.IO) { probes.clearObservations() }
                    busy = false
                    show()
                }
            }
        }
        actions += "Предпросмотр классификации" to {
            val profiles = s.profiles
            val i = if (profiles.size == 1) {
                0
            } else {
                val labels = profiles.map { p -> p.name + if (p.id == s.activeId) " (текущий)" else "" }
                choose("Профиль для предпросмотра", labels + "Сравнить все профили")
            }
            if (i >= 0) {
                val p = profiles.getOrNull(i)
                preview(s, p?.id, p?.name ?: "Сравнить все профили")
            }
        }
        actions += "Добавить группу" to { name("Добавить группу", "")?.let { save { editor.addGroup(s, it) } } }
        if (editor.copyGroupSources(s).isNotEmpty()) actions += "Копировать группу в профиль" to { copyGroup(s) }
        if (active.groups.any { it.kind != ServiceKind.UNKNOWN && it.selectors.size > 1 }) actions += "Разделить группу" to { splitGroup(s) }
        if (active.groups.any { editor.mergeTargets(s, it.id).isNotEmpty() }) actions += "Объединить группы" to { mergeGroups(s) }
        if (active.groups.any { g ->
                g.selectors.any {
                    editor.moveTargets(s, g.id, setOf(it.id)).isNotEmpty()
                }
            }
        ) {
            actions += "Перенести правило" to { changeRule(s, move = true) }
        }
        if (active.groups.any {
                it.kind != ServiceKind.UNKNOWN && it.selectors.isNotEmpty()
            }
        ) {
            actions += "Исключить правило из группы" to { changeRule(s, move = false) }
        }
        if (active.groups.any { editor.individualRules(s, it.id).isNotEmpty() }) actions += "Индивидуальная стратегия сервиса" to { individualStrategy(s) }
        active.groups.filter { it.kind != ServiceKind.UNKNOWN }.forEach { g ->
            actions += (
                "Группа: ${g.name} · ${g.priority} · " +
                    if (g.access == ServiceAccess.BLOCK) "сохранённый запрет" else "базовый доступ"
                ) to { group(s, g) }
        }
        val selected = choose("Адаптивные профили · " + active.name, actions.map { it.first }, firewallStatus(s, live) + "\n" + WARNING)
        if (selected >= 0) actions[selected].second()
    }

    private fun choose(title: String, choices: List<String>, note: String = WARNING): Int {
        val selected = JOptionPane.showInputDialog(parent, note, title, JOptionPane.PLAIN_MESSAGE, null, choices.toTypedArray(), choices.firstOrNull())
        return choices.indexOf(selected)
    }

    private fun discovery(s: ServiceProfileState) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val result = withContext(Dispatchers.IO) { service.discoveryReport(s.revision) }
            busy = false
            if (result is Outcome.Failure) { error(result.errors.first().message); return@launch }
            val report = result.valueOrNull() ?: return@launch
            if (!report.enabled) {
                if (confirm(
                        "На 30 минут разрешить хранение в RAM точных явно известных доменов и подтверждённых пакетов приложений? " +
                            "До 64 записей, без URL и содержимого. Ничего не сохраняется на диск до принятия группы.",
                    )
                ) {
                    busy = true
                    val ok = withContext(Dispatchers.IO) { service.setDiscovery(s.revision, true) }
                    busy = false
                    if (ok) discovery(s) else show()
                }
                return@launch
            }
            val rows = report.candidates.mapIndexed { i, item ->
                "${i + 1}. ${item.kind}: ${item.value} · ${item.observations} · ${item.network} · ${item.executor}"
            }
            val i = choose(
                "Обнаружение сервисов", listOf("Остановить и очистить") + rows,
                "Предложения после 5 наблюдений. Сбор ограничен 30 минутами.",
            )
            if (i < 0) return@launch
            if (i == 0) {
                busy = true
                withContext(Dispatchers.IO) { service.setDiscovery(s.revision, false) }
                busy = false
                show()
                return@launch
            }
            val item = report.candidates[i - 1]
            val choices = arrayOf("Создать группу", "Отклонить", "Отмена")
            when (
                JOptionPane.showOptionDialog(
                    parent, rows[i - 1] + "\nСохранится точное правило новой группы без адаптации и блокировки.",
                    "Обнаружение сервисов", JOptionPane.DEFAULT_OPTION, JOptionPane.INFORMATION_MESSAGE, null, choices, choices[2],
                )
            ) {
                0 -> name("Название новой группы", "")?.let { save { service.acceptDiscovery(s.revision, item.id, it) } }
                1 -> {
                    busy = true
                    withContext(Dispatchers.IO) { service.dismissDiscovery(s.revision, item.id) }
                    busy = false
                    discovery(s)
                }
            }
        }
    }

    private fun learningReview(s: ServiceProfileState) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val result = withContext(Dispatchers.IO) { service.learningReport(s.revision) }
            busy = false
            if (result is Outcome.Failure) { error(result.errors.first().message); return@launch }
            val reviews = result.valueOrNull()?.reviews.orEmpty()
            if (reviews.isEmpty()) {
                JOptionPane.showMessageDialog(parent, "Нет подтверждённых наблюдений в текущем окне.", "Наблюдения", JOptionPane.INFORMATION_MESSAGE)
                return@launch
            }
            val rows = reviews.mapIndexed { i, r ->
                val m = r.summary
                "${i + 1}. ${r.groupName} · ${m.key.network} · ${m.key.executor} · наблюдений: ${m.observations}" +
                    if (r.suggested) " · предложен баланс" else ""
            }
            val i = choose("Наблюдения и предложения", rows, "Локальные агрегаты, отдельно по сети и исполнителю.")
            if (i < 0) return@launch
            val r = reviews[i]
            val m = r.summary
            val latency = m.meanFirstByteMillis?.toLong()?.toString() ?: "—"
            val detail = rows[i] + "\nОтсчётов первого байта: ${m.responseSamples}; EWMA: $latency мс (не RTT)."
            if (!r.suggested) {
                JOptionPane.showMessageDialog(parent, detail, "Наблюдения", JOptionPane.INFORMATION_MESSAGE)
                return@launch
            }
            val choices = arrayOf("Сохранить баланс", "Отклонить", "Отмена")
            when (
                JOptionPane.showOptionDialog(
                    parent,
                    detail + "\n\nПредложение по частоте наблюдений, не доказательство ускорения. Изменится только сохранённая стратегия группы.",
                    "Предложение", JOptionPane.DEFAULT_OPTION,
                    JOptionPane.INFORMATION_MESSAGE, null, choices, choices[2],
                )
            ) {
                0 -> save { service.acceptLearningReview(s.revision, m.key) }
                1 -> {
                    busy = true
                    withContext(Dispatchers.IO) { service.dismissLearningReview(s.revision, m.key) }
                    busy = false
                    learningReview(s)
                }
            }
        }
    }

    private fun preview(s: ServiceProfileState, profileId: String?, profileName: String) {
        val text = JOptionPane.showInputDialog(
            parent,
            "Офлайн-проверка сохранённой ревизии, не живой фаервол. Например domain=example.org; port=443; protocol=tcp. Поля: domain, ip, app, port, protocol.",
            "Предпросмотр классификации", JOptionPane.PLAIN_MESSAGE,
        ) ?: return
        if (profileId == null) {
            val results = editor.previewAll(s, text)
            if (results == null) { error("Некорректные поля предпросмотра"); return }
            val report = results.joinToString("\n\n") { result ->
                val d = result.decision
                val p = s.profiles.first { it.id == d.profileId }
                val selected = result.groups.firstOrNull { it.id == d.selectedGroup }?.name ?: "—"
                val current = if (p.id == s.activeId) " (текущий)" else ""
                "${p.name}$current\nРевизия: ${result.revision}; группа: $selected\n" +
                    "${d.access} · ${d.strategy} · ${d.confidence}"
            }
            JOptionPane.showMessageDialog(
                parent,
                JScrollPane(JTextArea(report, 15, 55).apply { isEditable = false; lineWrap = true; wrapStyleWord = true }),
                "Сравнить все профили", JOptionPane.INFORMATION_MESSAGE,
            )
            return
        }
        val result = editor.preview(s, profileId, text)
        if (result == null) { error("Некорректные поля предпросмотра"); return }
        val d = result.decision
        val selected = result.groups.firstOrNull { it.id == d.selectedGroup }?.name ?: "—"
        val reason = when (d.reason) {
            com.dpsmpx.dppass.routing.ServiceDecisionReason.EXPLICIT_BLOCK -> "Явный запрет выше любого приоритета."
            com.dpsmpx.dppass.routing.ServiceDecisionReason.AMBIGUOUS -> "Равные максимальные приоритеты: адаптация отключена."
            com.dpsmpx.dppass.routing.ServiceDecisionReason.CLASSIFIED -> "Выбрана группа с наибольшим надёжным приоритетом."
            else -> "Нет надёжного совпадения: базовая политика, без адаптации."
        }
        val report = buildString {
            appendLine(profileName)
            appendLine("Сохранённая ревизия: ${result.revision}; группа: $selected")
            appendLine("Стратегия: ${d.strategy}; достоверность: ${d.confidence}")
            appendLine(reason)
            for (g in result.groups) {
                appendLine("\n${g.name} · ${g.priority} · ${g.strategy} · ${g.access}")
                appendLine(ServiceSelectorText.format(g.selectors))
            }
        }
        JOptionPane.showMessageDialog(
            parent,
            JScrollPane(
                JTextArea(report, 15, 55).apply {
                    isEditable = false
                    lineWrap = true
                    wrapStyleWord = true
                },
            ),
            "Предпросмотр классификации", JOptionPane.INFORMATION_MESSAGE,
        )
    }

    private fun copyGroup(s: ServiceProfileState) {
        val sources = editor.copyGroupSources(s)
        if (sources.isEmpty()) return
        val sourceIndex = if (sources.size == 1) 0 else choose("Исходный профиль", sources.map { it.name })
        if (sourceIndex < 0) return
        val source = sources[sourceIndex]
        val groups = source.groups.filter { editor.copyGroupTargets(s, source.id, it.id).isNotEmpty() }
        val index = choose("Копировать группу", groups.map { it.name })
        if (index < 0) return
        val group = groups[index]
        val targets = editor.copyGroupTargets(s, source.id, group.id)
        val target = choose("Профиль назначения", targets.map { it.name })
        if (target < 0) return
        val name = name("Название копии", group.name) ?: return
        if (confirm(
                "Скопировать группу и её правила в «${targets[target].name}»? Доступ, стратегия и приоритет сохранятся. " +
                    "Возможны пересечения правил. Активный профиль не изменится; наблюдения и автоматическая адаптация будут сброшены.",
            )
        ) {
            save { editor.copyGroup(s, source.id, group.id, targets[target].id, name) }
        }
    }

    private fun splitGroup(s: ServiceProfileState, profileId: String = s.activeId) {
        val groups = s.profiles.singleOrNull { it.id == profileId }?.groups.orEmpty().filter { it.kind != ServiceKind.UNKNOWN && it.selectors.size > 1 }
        val i = choose("Разделить группу", groups.mapIndexed { n, g -> "${n + 1}. ${g.name}" })
        if (i < 0) return
        val group = groups[i]
        val rule = choose(
            "Правило в новую группу",
            group.selectors.mapIndexed { n, selector ->
                "${n + 1}. ${ServiceSelectorText.format(listOf(selector))}"
            },
        )
        if (rule < 0) return
        val name = name("Название новой группы", "") ?: return
        if (confirm(REORGANIZE) && (profileId == s.activeId || confirm(PREPARE_PROFILE))) {
            save { editor.splitGroup(s, profileId, group.id, setOf(group.selectors[rule].id), name) }
        }
    }

    private fun mergeGroups(s: ServiceProfileState, profileId: String = s.activeId) {
        val sources = s.profiles.singleOrNull { it.id == profileId }?.groups.orEmpty().filter { editor.mergeTargets(s, profileId, it.id).isNotEmpty() }
        val i = choose("Объединить группы", sources.mapIndexed { n, g -> "${n + 1}. ${g.name}" })
        if (i < 0) return
        val source = sources[i]
        val targets = editor.mergeTargets(s, profileId, source.id)
        val target = choose("Группа назначения", targets.mapIndexed { n, g -> "${n + 1}. ${g.name}" })
        if (target >= 0 && confirm(REORGANIZE) && (profileId == s.activeId || confirm(PREPARE_PROFILE))) {
            save { editor.mergeGroups(s, profileId, source.id, targets[target].id) }
        }
    }

    private fun changeRule(s: ServiceProfileState, move: Boolean, profileId: String = s.activeId) {
        val title = if (move) "Перенести правило" else "Исключить правило из группы"
        val groups = s.profiles.singleOrNull { it.id == profileId }?.groups.orEmpty().filter { g ->
            g.kind != ServiceKind.UNKNOWN && g.selectors.any { !move || editor.moveTargets(s, profileId, g.id, setOf(it.id)).isNotEmpty() }
        }
        if (groups.isEmpty()) return
        val i = choose(title, groups.mapIndexed { n, g -> "${n + 1}. ${g.name}" })
        if (i < 0) return
        val source = groups[i]
        val rules = source.selectors.filter { !move || editor.moveTargets(s, profileId, source.id, setOf(it.id)).isNotEmpty() }
        val rule = choose(title, rules.mapIndexed { n, selector -> "${n + 1}. ${ServiceSelectorText.format(listOf(selector))}" })
        if (rule < 0) return
        val id = rules[rule].id
        if (!move) {
            if (confirm(
                    "Удалить это правило? Может исчезнуть его запрет доступа. Другие совпадающие правила сохраняются. " +
                        "Наблюдения будут сброшены.",
                ) && (profileId == s.activeId || confirm(PREPARE_PROFILE))
            ) {
                save { editor.removeSelector(s, profileId, source.id, id) }
            }
        } else {
            val targets = editor.moveTargets(s, profileId, source.id, setOf(id))
            val target = choose("Группа назначения", targets.mapIndexed { n, g -> "${n + 1}. ${g.name} · ${g.priority} · ${g.strategy}" })
            if (target >= 0 && confirm(
                    "Перенести правило? Доступ не изменится, но стратегия, приоритет и классификация могут измениться. " +
                        "Наблюдения будут сброшены.",
                ) && (profileId == s.activeId || confirm(PREPARE_PROFILE))
            ) {
                save { editor.moveSelectors(s, profileId, source.id, targets[target].id, setOf(id)) }
            }
        }
    }

    private fun individualStrategy(s: ServiceProfileState, profileId: String = s.activeId) {
        val title = "Индивидуальная стратегия сервиса"
        val profile = s.profiles.singleOrNull { it.id == profileId } ?: return
        val groups = profile.groups.filter { editor.individualRules(s, profileId, it.id).isNotEmpty() }
        if (groups.isEmpty()) return
        val i = choose(title, groups.mapIndexed { n, g -> "${n + 1}. ${g.name}" })
        if (i < 0) return
        val group = groups[i]
        val rules = editor.individualRules(s, profileId, group.id)
        val rule = choose(title, rules.mapIndexed { n, selector -> "${n + 1}. ${ServiceSelectorText.format(listOf(selector))}" })
        if (rule < 0) return
        val strategy = choose("Стратегия", listOf("Выключена", "Баланс", "Низкая задержка", "Стабильная передача", "Доступность"))
        if (strategy < 0) return
        val name = name("Название новой группы", "") ?: return
        if (confirm(
                "Перенести правило в отдельную группу с приоритетом 100? Запреты сохраняются, равный приоритет отключает адаптацию при пересечении. " +
                    "Наблюдения будут сброшены.",
            ) && (profileId == s.activeId || confirm(PREPARE_PROFILE))
        ) {
            save { editor.individualStrategy(s, profileId, group.id, rules[rule].id, name, ServiceStrategy.entries[strategy]) }
        }
    }

    private fun editInactive(s: ServiceProfileState, profileId: String) {
        val profile = s.profiles.singleOrNull { it.id == profileId && it.id != s.activeId } ?: return
        val groups = profile.groups.filter { it.kind != ServiceKind.UNKNOWN }
        val operations = mutableListOf<Pair<String, () -> Unit>>()
        if (groups.any { it.selectors.size > 1 }) operations += "Разделить группу" to { splitGroup(s, profileId) }
        if (groups.any { editor.mergeTargets(s, profileId, it.id).isNotEmpty() }) {
            operations += "Объединить группы" to { mergeGroups(s, profileId) }
        }
        if (groups.any { g -> g.selectors.any { editor.moveTargets(s, profileId, g.id, setOf(it.id)).isNotEmpty() } }) {
            operations += "Перенести правило" to { changeRule(s, move = true, profileId = profileId) }
        }
        if (groups.any { it.selectors.isNotEmpty() }) {
            operations += "Исключить правило из группы" to { changeRule(s, move = false, profileId = profileId) }
        }
        if (groups.any { editor.individualRules(s, profileId, it.id).isNotEmpty() }) {
            operations += "Индивидуальная стратегия сервиса" to { individualStrategy(s, profileId) }
        }
        val choices = listOf("Добавить группу", "Срок хранения наблюдений") + operations.map { it.first } + groups.map { it.name }
        val i = choose(profile.name, choices, PREPARE_PROFILE)
        when {
            i < 0 -> return
            i == 0 -> name("Добавить группу", "")?.let {
                if (confirm(PREPARE_PROFILE)) save { editor.addGroup(s, profileId, it) }
            }
            i == 1 -> {
                val minutes = listOf(1L, 60L, 1440L, 4320L, 10080L, 20160L, 43200L)
                val labels = minutes.map { "$it мин" + if (it * 60_000L == profile.observationWindowMillis) " (текущий)" else "" }
                val index = choose("Срок хранения наблюдений", labels, PREPARE_PROFILE)
                if (index >= 0 && minutes[index] * 60_000L != profile.observationWindowMillis && confirm(PREPARE_PROFILE)) {
                    save { editor.observationWindow(s, profileId, minutes[index] * 60_000L) }
                }
            }
            i - 2 < operations.size -> operations[i - 2].second()
            else -> group(s, groups[i - 2 - operations.size], profileId)
        }
    }

    private fun group(s: ServiceProfileState, g: ServiceGroup, profileId: String = s.activeId) {
        val name = JTextField(g.name, 32)
        val priority = JSpinner(SpinnerNumberModel(g.priority, 0, 100, 1))
        val strategy = JComboBox(arrayOf("Выключена", "Баланс", "Низкая задержка", "Стабильная передача", "Доступность")).apply {
            selectedIndex = ServiceStrategy.entries.indexOf(g.strategy)
        }
        val block = JCheckBox("Сохранить правило запрета", g.access == ServiceAccess.BLOCK)
        val rules = JTextArea(ServiceSelectorText.format(g.selectors), 8, 40)
        val form = JPanel().apply {
            layout = BoxLayout(this, BoxLayout.Y_AXIS)
            add(Widgets.note().apply { text = WARNING; columns = 40 })
            add(JLabel("Название")); add(name)
            add(JLabel("Приоритет 0–100")); add(priority)
            add(JLabel("Стратегия")); add(strategy)
            add(block)
            add(Widgets.note().apply { text = RULES; columns = 40 })
            add(JScrollPane(rules))
        }
        val choices = if (g.kind == ServiceKind.CUSTOM) arrayOf("Сохранить", "Отмена", "Удалить группу") else arrayOf("Сохранить", "Отмена")
        when (
            JOptionPane.showOptionDialog(
                parent, form, "Группа: " + g.name, JOptionPane.DEFAULT_OPTION,
                JOptionPane.PLAIN_MESSAGE, null, choices, choices[0],
            )
        ) {
            0 -> {
                val n = name.text
                val p = priority.value as Int
                val a = if (block.isSelected) ServiceAccess.BLOCK else ServiceAccess.KEEP_BASE_POLICY
                val st = ServiceStrategy.entries[strategy.selectedIndex]
                val text = rules.text
                if (profileId == s.activeId || confirm(PREPARE_PROFILE)) {
                    save { editor.editGroup(s, profileId, g.id, n, a, st, p, text) }
                }
            }
            2 -> if (confirm("Удалить группу и её правила?") && (profileId == s.activeId || confirm(PREPARE_PROFILE))) {
                save { editor.removeGroup(s, profileId, g.id) }
            }
        }
    }

    private fun name(title: String, initial: String): String? =
        JOptionPane.showInputDialog(parent, title, initial)
    private fun confirm(text: String): Boolean =
        JOptionPane.showConfirmDialog(parent, text, "Адаптивные профили", JOptionPane.OK_CANCEL_OPTION) == JOptionPane.OK_OPTION
    private fun error(text: String) = JOptionPane.showMessageDialog(parent, text, "Не сохранено", JOptionPane.WARNING_MESSAGE)

    companion object {
        private const val PREPARE_PROFILE = "Текущий профиль останется выбранным. Наблюдения будут сброшены, автоматическая адаптация отключена."
        private const val PROBE_UNAVAILABLE = "Нужны обычное подключение Xray в режиме локального прокси, " +
            "включённое обучение и точный разрешённый домен в активном профиле."
        private const val WARNING = "Эксперимент: обычный Xray, в TUN только IP, в локальном прокси IP и явное имя назначения. " +
            "ROOT, relay, раздача, V2Fly и трафик вне области не охвачены. Автопереключение пока не реализовано. Обучение требует анализатора."
        private const val LEARNING = "Разрешить локальные агрегаты метаданных? Адреса и содержимое не сохраняются этой моделью. " +
            "Журнал анализатора управляется отдельно."
        private const val REORGANIZE = "Сохранить новую структуру? Доступ, стратегия и приоритет правил не изменятся, " +
            "но классификация пересечений может измениться. Локальные наблюдения будут сброшены."
        private const val RULES = "Правило на строку. AND: ; OR: запятая. Например suffix=example.org; protocol=tcp; port=443. " +
            "Поля: domain, suffix, ip, app, protocol, port."
    }
}

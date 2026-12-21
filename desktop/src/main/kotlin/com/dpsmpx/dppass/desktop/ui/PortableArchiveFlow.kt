package com.dpsmpx.dppass.desktop.ui

import com.dpsmpx.dppass.connection.PortableRegistrationMode
import com.dpsmpx.dppass.connection.PortableSubscriptionArchive
import com.dpsmpx.dppass.connection.PortableSubscriptionPreview
import com.dpsmpx.dppass.desktop.DesktopGraph
import com.dpsmpx.dppass.desktop.DesktopPrefs
import com.dpsmpx.dppass.desktop.DesktopSession
import com.dpsmpx.dppass.desktop.PortableArchiveFile
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.map
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.awt.Component
import java.awt.Dimension
import java.awt.GridLayout
import java.io.File
import javax.swing.JCheckBox
import javax.swing.JFileChooser
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JPasswordField
import javax.swing.JScrollPane
import javax.swing.filechooser.FileNameExtensionFilter

/** One operation at a time; passwords and plaintext are never clipboard data. */
internal class PortableArchiveFlow(
    private val parent: Component,
    private val graph: DesktopGraph,
    private val prefs: DesktopPrefs,
    private val session: DesktopSession,
    private val scope: CoroutineScope,
    private val changed: () -> Unit,
) {
    private var busy = false

    fun menu() {
        if (busy) return info("Операция с архивом уже выполняется.")
        val choices = arrayOf("Экспорт…", "Импорт…", "Отмена")
        when (
            JOptionPane.showOptionDialog(
                parent, "Зашифрованный переносимый архив подписок DPpass.", TITLE,
                JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null, choices, choices[0],
            )
        ) {
            0 -> export()
            1 -> importFile()
        }
    }

    private fun chooser() = JFileChooser().apply {
        fileFilter = FileNameExtensionFilter("DPpass (*.dppsub)", "dppsub")
    }

    private fun export() {
        val items = graph.core.subscriptions.state().valueOrNull()?.items
        if (items.isNullOrEmpty()) {
            info("Нет подписок для экспорта.")
            return
        }
        val sources = items.mapIndexed { index, subscription ->
            subscription.id to JCheckBox("${index + 1}. ${subscription.name}", true)
        }.toMap()
        val snapshot = JCheckBox("Включить принятые профили выбранного источника и их маршрутизацию/DNS", true)
        val profileState = graph.core.serviceProfiles.state().valueOrNull()
        val serviceProfiles = profileState?.profiles.orEmpty().mapIndexed { index, profile ->
            profile.id to JCheckBox("${index + 1}. ${profile.name}", false)
        }.toMap()
        val preferences = JCheckBox("Включить общие пользовательские настройки")
        val advisor = JCheckBox("Включить модель TransportAdvisor (без истории серверов)").apply {
            isEnabled = graph.core.portableAdvisorExportAvailable()
        }
        val chooser = chooser().apply { selectedFile = File("dppass-subscriptions.dppsub") }
        if (chooser.showSaveDialog(parent) != JFileChooser.APPROVE_OPTION) return
        val selected = chooser.selectedFile
        val target = if (selected.name.endsWith(".dppsub", ignoreCase = true)) selected else File(selected.parentFile, selected.name + ".dppsub")
        val first = JPasswordField(24)
        val second = JPasswordField(24)
        val include = JCheckBox("Включить прежние идентификаторы регистрации")
        val form = JPanel(GridLayout(0, 1, 0, Widgets.STEP)).apply {
            add(note("Архив содержит секреты. Используйте длинный уникальный пароль. Утерянный пароль не восстанавливается. Существующий файл не заменяется."))
            add(JLabel("Пароль (12–256 символов):"))
            add(first)
            add(JLabel("Повторите пароль:"))
            add(second)
            add(note("Выберите подписки для экспорта."))
            val sourcePanel = JPanel(GridLayout(0, 1, 0, Widgets.STEP)).apply {
                sources.values.forEach { add(it) }
            }
            add(JScrollPane(sourcePanel).apply { preferredSize = Dimension(440, minOf(200, 36 * sources.size + 8)) })
            add(include)
            add(snapshot)
            add(note("Выберите профили сервисов для экспорта (без обучения и согласий)."))
            if (serviceProfiles.isNotEmpty()) {
                val profilePanel = JPanel(GridLayout(0, 1, 0, Widgets.STEP)).apply {
                    serviceProfiles.values.forEach { add(it) }
                }
                add(JScrollPane(profilePanel).apply { preferredSize = Dimension(440, minOf(160, 36 * serviceProfiles.size + 8)) })
            }
            add(preferences)
            add(advisor)
            if (!advisor.isEnabled) add(note("Нет модели с подтверждённым недавним локальным обучением."))
        }
        val confirmed = confirm(form, "Экспорт архива")
        val password = first.password
        val repeat = second.password
        first.text = ""
        second.text = ""
        val valid = password.size in 12..256 && password.contentEquals(repeat)
        repeat.fill('\u0000')
        if (!confirmed || !valid) {
            password.fill('\u0000')
            if (confirmed) info("Пароли не совпадают или имеют недопустимую длину.")
            return
        }
        val ids = sources.filterValues { it.isSelected }.keys.toSet()
        if (ids.isEmpty()) {
            password.fill('\u0000')
            info("Выберите хотя бы одну подписку.")
            return
        }
        val preferred = prefs.selectedServer
        val includeRegistration = include.isSelected
        val includeSnapshot = snapshot.isSelected
        val profileIds = serviceProfiles.filterValues { it.isSelected }.keys.toSet()
        val profileRevision = profileState?.revision?.takeIf { profileIds.isNotEmpty() }
        val portablePreferences = prefs.portablePreferences().takeIf { preferences.isSelected }
        val includeAdvisor = advisor.isSelected
        busy = true
        scope.launch(Edt, start = CoroutineStart.UNDISPATCHED) {
            try {
                val written = withContext(Dispatchers.IO) {
                    val result = graph.core.subscriptions.exportPortable(
                        password, includeRegistration, preferred, ids, includeSnapshot,
                        profileIds.isNotEmpty(), portablePreferences, includeAdvisor,
                        profileIds.takeIf { it.isNotEmpty() }, profileRevision,
                    )
                    val bytes = result.valueOrNull() ?: return@withContext null
                    try {
                        PortableArchiveFile.writeVerified(target.toPath(), bytes)
                    } finally {
                        bytes.fill(0)
                    }
                }
                info(
                    when {
                        written == PortableArchiveFile.WriteResult.VERIFIED -> "Зашифрованный архив сохранён и проверен."
                        written == PortableArchiveFile.WriteResult.READBACK_UNCONFIRMED ->
                            "Файл может существовать, но его проверка не пройдена. Экспортируйте архив под новым именем."
                        written == null && includeAdvisor && !graph.core.portableAdvisorExportAvailable() ->
                            "Нет свежей совместимой модели для экспорта."
                        else -> "Архив не сохранён. Проверьте пароль, данные и выберите новое имя файла."
                    },
                )
            } finally {
                password.fill('\u0000')
                busy = false
            }
        }
    }

    private fun importFile() {
        val chooser = chooser()
        if (chooser.showOpenDialog(parent) != JFileChooser.APPROVE_OPTION) return
        val path = chooser.selectedFile.toPath()
        val field = JPasswordField(24)
        val confirmed = confirm(field, "Пароль архива")
        val password = field.password
        field.text = ""
        if (!confirmed) {
            password.fill('\u0000')
            return
        }
        busy = true
        scope.launch(Edt, start = CoroutineStart.UNDISPATCHED) {
            try {
                val checked = withContext(Dispatchers.IO) {
                    val bytes = PortableArchiveFile.read(path) ?: return@withContext null
                    try {
                        PortableSubscriptionArchive.inspect(bytes, password).valueOrNull()
                    } finally {
                        bytes.fill(0)
                    }
                }
                password.fill('\u0000')
                if (checked == null) {
                    info("Архив не прочитан: неверный пароль, формат или размер.")
                } else {
                    chooseImport(checked)
                }
            } finally {
                password.fill('\u0000')
                busy = false
            }
        }
    }

    private suspend fun chooseImport(preview: PortableSubscriptionPreview) {
        if (preview.serviceProfileCount == 0 && preview.preferences == null && preview.advisorTrainedMillis == null &&
            preview.serverPriorTrainedMillis == null && preview.contextPriorExecutors.isEmpty()
        ) {
            preview(preview)
            return
        }
        val choices = mutableListOf("Подписки")
        if (preview.serviceProfileCount > 0) choices += "Профили сервисов"
        if (preview.preferences != null) choices += "Общие настройки"
        if (preview.advisorTrainedMillis != null) choices += "Модель TransportAdvisor"
        if (preview.serverPriorTrainedMillis != null) choices += "Серверная модель (только Android)"
        if (preview.contextPriorExecutors.isNotEmpty()) choices += "Контекстные модели (только Android)"
        choices += "Отмена"
        val choice = JOptionPane.showOptionDialog(
            parent,
            "Выберите отдельную операцию восстановления.", TITLE,
            JOptionPane.DEFAULT_OPTION, JOptionPane.PLAIN_MESSAGE, null, choices.toTypedArray(), choices[0],
        )
        when (choices.getOrNull(choice)) {
            "Подписки" -> preview(preview)
            "Профили сервисов" -> previewServiceProfiles(preview)
            "Общие настройки" -> previewPreferences(preview)
            "Модель TransportAdvisor" -> previewAdvisor(preview)
            "Контекстные модели (только Android)" -> info(
                "Контекстные модели VPN и ROOT Socket предназначены для Android. Остальные разделы можно импортировать отдельно.",
            )
            "Серверная модель (только Android)" -> info(
                "Этот раздел предназначен для серверной MLP Android. Остальные разделы архива можно импортировать на Desktop отдельно.",
            )
        }
    }

    private suspend fun previewAdvisor(preview: PortableSubscriptionPreview) {
        val trained = preview.advisorTrainedMillis ?: return
        if (!graph.core.portableAdvisorIsFresh(preview)) return info("Модель устарела или дата обучения находится в будущем.")
        val date = java.text.DateFormat.getDateTimeInstance().format(java.util.Date(trained))
        val message = "Последнее обучение: $date.\n" +
            "Импортирует только 9 весов с начальным коэффициентом 0,25. " +
            "Требуется пустая локальная модель и отсутствие её записи на диске. " +
            "Применимость опыта в другой сети не гарантирована. VPN не запускается. Остановите VPN перед импортом."
        if (!confirm(note(message), "Импорт модели TransportAdvisor")) return
        val result = withContext(NonCancellable + Dispatchers.IO) {
            session.withArchiveImport { graph.core.importPortableAdvisor(preview) }
        }
        changed()
        info(
            if (result.isSuccess) {
                "Стартовые веса модели сохранены. VPN не запущен."
            } else {
                "Модель не импортирована. Проверьте её возраст, локальное хранилище и состояние VPN."
            },
        )
    }

    private suspend fun previewPreferences(preview: PortableSubscriptionPreview) {
        val imported = preview.preferences ?: return
        val current = prefs.portablePreferences()
        fun flag(value: Boolean) = if (value) "Вкл." else "Выкл."
        val message = "Проверка сети: ${flag(current.checkOnNetworkChange)} → ${flag(imported.checkOnNetworkChange)}\n" +
            "Разбиение ClientHello: ${flag(current.splitClientHello)} → ${flag(imported.splitClientHello)}\n" +
            "Экспериментальные функции: ${flag(current.desyncExperiment)} → ${flag(imported.desyncExperiment)}\n" +
            "Настройки вступят в силу при следующем подключении. Согласия и маршруты не переносятся."
        if (!confirm(note(message), "Импорт общих настроек")) return
        val result = withContext(NonCancellable + Dispatchers.IO) {
            session.withArchiveImport {
                if (prefs.applyPortablePreferences(current, imported)) {
                    Outcome.Success(Unit)
                } else {
                    Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "настройки изменились или не сохранены")
                }
            }
        }
        changed()
        info(
            if (result.isSuccess) {
                "Общие настройки сохранены."
            } else {
                "Настройки не сохранены. Проверьте состояние подключения и повторите импорт."
            },
        )
    }

    private suspend fun previewServiceProfiles(preview: PortableSubscriptionPreview) {
        val current = graph.core.serviceProfiles.state().valueOrNull()
            ?: return info("Не удалось прочитать текущие профили сервисов.")
        val conflicts = preview.conflictingServiceProfileIds(current)
        val copyConflicts = JCheckBox("Добавить конфликтующие профили как независимые копии")
        val profiles = preview.serviceProfileChoices.mapIndexed { index, choice ->
            val suffix = if (choice.id in conflicts) " — конфликт ID" else ""
            choice.id to JCheckBox("${index + 1}. ${choice.displayName}$suffix")
        }.toMap()
        val form = JPanel(GridLayout(0, 1, 0, Widgets.STEP)).apply {
            add(
                note(
                    "Выберите профили. Они добавляются без активации и переноса согласий, существующие не заменяются. Остановите VPN. " +
                        "Конфликт ID отклоняется, если не разрешено создание копии. Подписки не меняются.",
                ),
            )
            profiles.values.forEach { add(it) }
            if (conflicts.isNotEmpty()) add(copyConflicts)
        }
        if (!confirm(form, "Импорт профилей сервисов")) return
        val ids = profiles.filterValues { it.isSelected }.keys.toSet()
        if (ids.isEmpty()) return info("Выберите хотя бы один профиль.")
        val allowCopies = copyConflicts.isSelected
        val result = withContext(NonCancellable + Dispatchers.IO) {
            session.withArchiveImport {
                graph.core.serviceProfiles.importPortableProfiles(current.revision, preview, ids, allowCopies)
            }
        }
        changed()
        info(
            if (result.isSuccess) {
                "Выбранные профили доступны в настройках. Активный профиль не изменён."
            } else {
                "Профили не импортированы. Проверьте конфликты, лимит, ревизию и остановите VPN."
            },
        )
    }

    private suspend fun preview(preview: PortableSubscriptionPreview) {
        val sources = preview.sourceChoices.associate { choice ->
            choice.subscriptionId to JCheckBox("${choice.position}. ${choice.displayName}", true)
        }
        val registrations = preview.registrationChoices.associate { choice ->
            choice.subscriptionId to JCheckBox("${choice.position}. ${choice.displayName}")
        }
        val full = JCheckBox("Восстановить принятые профили и их маршрутизацию/DNS").apply {
            isEnabled = preview.acceptedProfileCount > 0
        }
        val owner = preview.sourceChoices.firstOrNull { it.ownsAcceptedConfig }?.subscriptionId
        for ((id, source) in sources) {
            source.addItemListener {
                registrations[id]?.apply {
                    isEnabled = source.isSelected
                    if (!source.isSelected) isSelected = false
                }
                if (id == owner) {
                    full.isEnabled = source.isSelected
                    if (!source.isSelected) full.isSelected = false
                }
            }
        }
        val form = JPanel(GridLayout(0, 1, 0, Widgets.STEP)).apply {
            add(JLabel("Подписок: ${preview.subscriptionCount}; регистраций: ${preview.registrationCount}; профилей: ${preview.acceptedProfileCount}"))
            add(
                note(
                    "Существующие подписки не заменяются. Запросов поставщику и запуска VPN не будет. " +
                        "Полное восстановление требует пустой книги и истории активаций. На другом устройстве оставьте прежнюю регистрацию выключенной.",
                ),
            )
            add(note("Выберите подписки для импорта. Снятие выбора отключает перенос их регистрации и связанного снимка."))
            val sourcePanel = JPanel(GridLayout(0, 1, 0, Widgets.STEP)).apply {
                sources.values.forEach { add(it) }
            }
            add(JScrollPane(sourcePanel).apply { preferredSize = Dimension(440, minOf(200, 36 * sources.size + 8)) })
            if (registrations.isNotEmpty()) {
                add(note("Отметьте только подписки, для которых это то же устройство и поставщик разрешает восстановить прежнюю регистрацию."))
                val choices = JPanel(GridLayout(0, 1, 0, Widgets.STEP)).apply {
                    registrations.values.forEach { add(it) }
                }
                add(JScrollPane(choices).apply { preferredSize = Dimension(440, minOf(200, 36 * registrations.size + 8)) })
            }
            add(full)
        }
        if (!confirm(form, "Подтвердите офлайн-импорт")) return
        val selected = preview.selectSources(sources.filterValues { it.isSelected }.keys.toSet()).valueOrNull()
        if (selected == null) {
            info("Выберите хотя бы одну подписку.")
            return
        }
        val registrationIds = registrations.filterValues { it.isSelected }.keys.toSet()
        val mode = if (registrationIds.isNotEmpty()) PortableRegistrationMode.SAME_DEVICE_PROVIDER_PERMITS else PortableRegistrationMode.NEW_REGISTRATION
        val restoreProfiles = full.isSelected
        val result = withContext(NonCancellable + Dispatchers.IO) {
            session.withArchiveImport {
                if (restoreProfiles) {
                    graph.core.subscriptions.restorePortableWithConfig(selected, mode, registrationIds).map {
                        prefs.selectedServer = it.selectedProfile
                        "Восстановлено подписок: ${it.subscriptions}, профилей: ${it.profiles}. Автообновление выключено."
                    }
                } else {
                    graph.core.subscriptions.mergePortableSources(selected, mode, registrationIds).map {
                        "Добавлено: ${it.added}; существующих пропущено: ${it.skippedExisting}."
                    }
                }
            }
        }
        changed()
        when (result) {
            is Outcome.Success -> info(result.value)
            is Outcome.Failure -> info(
                "Импорт не выполнен. Остановите VPN; проверьте конфликты и состояние хранилища. Полное восстановление требует пустого состояния.",
            )
        }
    }

    private fun confirm(content: Component, title: String): Boolean =
        JOptionPane.showConfirmDialog(parent, content, title, JOptionPane.OK_CANCEL_OPTION, JOptionPane.PLAIN_MESSAGE) == JOptionPane.OK_OPTION

    private fun note(text: String) = Widgets.note().apply { this.text = text; columns = 48 }
    private fun info(text: String) = JOptionPane.showMessageDialog(parent, note(text), TITLE, JOptionPane.INFORMATION_MESSAGE)

    private companion object {
        const val TITLE = "Резервная копия подписок"
    }
}

package com.dpsmpx.dppass.desktop.ui

import com.dpsmpx.dppass.connection.ServiceProfileEditor
import com.dpsmpx.dppass.connection.ServiceProfileState
import com.dpsmpx.dppass.connection.ServiceProfiles
import com.dpsmpx.dppass.connection.ServiceSelectorText
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceStrategy
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.awt.Component
import javax.swing.BoxLayout
import javax.swing.JCheckBox
import javax.swing.JComboBox
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JSpinner
import javax.swing.SpinnerNumberModel
import javax.swing.JTextArea
import javax.swing.JTextField

/** Same revision-checked editor as Android; no claim of enforcement. */
class ServiceProfilesDialog(private val parent: Component, private val service: ServiceProfiles, private val scope: CoroutineScope) {
    private val editor = ServiceProfileEditor(service)
    private var busy = false

    fun show() {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val result = withContext(Dispatchers.IO) { service.state() }
            busy = false
            when (result) {
                is Outcome.Failure -> error(result.errors.first().message)
                is Outcome.Success -> menu(result.value)
            }
        }
    }

    private fun save(action: () -> Outcome<ServiceProfileState>) {
        if (busy) return
        busy = true
        scope.launch(Edt) {
            val result = withContext(Dispatchers.IO) { action() }
            busy = false
            if (result is Outcome.Failure) error(result.errors.first().message)
            show()
        }
    }

    private fun menu(s: ServiceProfileState) {
        val active = editor.active(s) ?: return
        val actions = mutableListOf<Pair<String, () -> Unit>>()
        actions += "Выбрать профиль" to {
            val labels = s.profiles.map { "• " + it.name }
            val selected = choose("Профиль", labels)
            if (selected >= 0) save { editor.select(s, s.profiles[selected].id) }
        }
        actions += "Создать профиль" to { name("Создать профиль", "")?.let { save { editor.create(s, it) } } }
        actions += "Переименовать профиль" to { name("Переименовать профиль", active.name)?.let { save { editor.rename(s, it) } } }
        if (s.profiles.size > 1) actions += "Удалить профиль" to {
            if (confirm("Удалить текущий профиль?")) save { editor.remove(s) }
        }
        actions += (if (s.learningEnabled) "Выключить обучение" else "Включить обучение") to {
            if (s.learningEnabled || confirm(LEARNING)) save { editor.learning(s, !s.learningEnabled) }
        }
        actions += "Сбросить наблюдения" to { if (confirm("Удалить локальные агрегаты обучения?")) { service.clearLearning(); show() } }
        actions += "Добавить группу" to { name("Добавить группу", "")?.let { save { editor.addGroup(s, it) } } }
        active.groups.filter { it.kind != ServiceKind.UNKNOWN }.forEach { g ->
            actions += ("Группа: ${g.name} · ${g.priority} · " + if (g.access == ServiceAccess.BLOCK) "запрет (не действует)" else "базовый доступ") to { group(s, g) }
        }
        val selected = choose("Адаптивные профили · " + active.name, actions.map { it.first })
        if (selected >= 0) actions[selected].second()
    }

    private fun choose(title: String, choices: List<String>): Int {
        val selected = JOptionPane.showInputDialog(parent, WARNING, title, JOptionPane.PLAIN_MESSAGE, null, choices.toTypedArray(), choices.firstOrNull())
        return choices.indexOf(selected)
    }

    private fun group(s: ServiceProfileState, g: ServiceGroup) {
        val name = JTextField(g.name, 32)
        val priority = JSpinner(SpinnerNumberModel(g.priority, 0, 100, 1))
        val strategy = JComboBox(arrayOf("Выключена", "Баланс", "Низкая задержка", "Стабильная передача", "Доступность")).apply {
            selectedIndex = ServiceStrategy.entries.indexOf(g.strategy)
        }
        val block = JCheckBox("Сохранить намерение запрета (не действует)", g.access == ServiceAccess.BLOCK)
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
        when (JOptionPane.showOptionDialog(parent, form, "Группа: " + g.name, JOptionPane.DEFAULT_OPTION,
            JOptionPane.PLAIN_MESSAGE, null, choices, choices[0])) {
            0 -> {
                val n = name.text
                val p = priority.value as Int
                val a = if (block.isSelected) ServiceAccess.BLOCK else ServiceAccess.KEEP_BASE_POLICY
                val st = ServiceStrategy.entries[strategy.selectedIndex]
                val text = rules.text
                save { editor.editGroup(s, g.id, n, a, st, p, text) }
            }
            2 -> if (confirm("Удалить группу и её правила?")) save { editor.removeGroup(s, g.id) }
        }
    }

    private fun name(title: String, initial: String): String? =
        JOptionPane.showInputDialog(parent, title, initial)
    private fun confirm(text: String): Boolean =
        JOptionPane.showConfirmDialog(parent, text, "Адаптивные профили", JOptionPane.OK_CANCEL_OPTION) == JOptionPane.OK_OPTION
    private fun error(text: String) = JOptionPane.showMessageDialog(parent, text, "Не сохранено", JOptionPane.WARNING_MESSAGE)

    companion object {
        private const val WARNING = "Эксперимент: сохраняет настройки, но не блокирует соединения и не переключает сервер. Обучение требует включённого анализатора."
        private const val LEARNING = "Разрешить локальные агрегаты метаданных? Адреса и содержимое не сохраняются этой моделью. Журнал анализатора управляется отдельно."
        private const val RULES = "Правило на строку. AND: ; OR: запятая. Например suffix=example.org; protocol=tcp; port=443. Поля: domain, suffix, ip, app, protocol, port."
    }
}

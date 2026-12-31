package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.desktop.ui.DesktopWindow
import com.dpsmpx.dppass.diagnostics.Outcome
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.future.future
import java.io.File
import javax.swing.JOptionPane
import javax.swing.SwingUtilities
import kotlin.system.exitProcess

/** Замок каталога данных на всё время процесса: ссылка держит его от сборщика мусора. */
@Volatile
private var processLock: DesktopLock? = null

/**
 * Оболочка ПК: Linux (D-74) и Windows (D-97). Без аргументов — окно.
 * `--self-check FILE` (только Linux) — проверка туннеля на настоящем ядре
 * для `tools/desktop/netns_check.py` (отчёт — в FILE, код выхода 0 —
 * туннель поднялся и закрылся). `--windows-self-check DATA FILE` (только
 * Windows) — проверка комплекта для `tools/desktop/windows_package.py`
 * ([WindowsSelfCheck]). Запускатель `dppass.exe` своих аргументов не
 * передаёт: с правами администратора — только окно (T18).
 */
fun main(args: Array<String>) {
    val install = DesktopPaths.installDir(File(DesktopGraph::class.java.protectionDomain.codeSource.location.toURI()))
    val windows = WindowsHost.isWindows()
    if (!windows && args.size == 2 && args[0] == "--self-check") {
        val ok = CoroutineScope(Dispatchers.Default).future { SelfCheck.run(install, File(args[1])) }.get()
        exitProcess(if (ok) 0 else 1)
    }
    if (windows && args.size == 3 && args[0] == "--windows-self-check") {
        exitProcess(if (WindowsSelfCheck.run(install, File(args[1]), File(args[2]))) 0 else 1)
    }
    val home = System.getProperty("user.home")
    val data = if (windows) DesktopPaths.windowsDataDir(System.getenv(), home) else DesktopPaths.dataDir(System.getenv(), home)
    val paths = DesktopPaths(data, install, windows)
    // Один DPpass на пользователя (D-100); каталог не подготовлен — причину покажет граф.
    if (paths.prepare() is Outcome.Success) {
        processLock = DesktopLock.acquire(paths.data) ?: run {
            JOptionPane.showMessageDialog(null, "DPpass уже запущен: его окно открыто или свёрнуто.", "DPpass", JOptionPane.INFORMATION_MESSAGE)
            exitProcess(0)
        }
    }
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    // Одни настройки на окно и сеанс: оба их пишут (DesktopPrefs).
    val prefs = DesktopPrefs(File(paths.data, "settings.properties"))
    val graph = DesktopGraph.build(paths, prefs)
    val session = DesktopSession(graph, scope, prefs)
    // Выход — ядро и правила маршрутизации убираются и при закрытии окна, и по сигналу.
    val shutdown = Thread({
        CoroutineScope(Dispatchers.IO).future { session.shutdownNow() }.get()
    }, "dppass-shutdown")
    Runtime.getRuntime().addShutdownHook(shutdown)
    SwingUtilities.invokeLater { DesktopWindow(graph, session, prefs, scope).show() }
}

package com.dpsmpx.dppass.desktop.ui

import com.dpsmpx.dppass.desktop.DesktopGraph
import com.dpsmpx.dppass.engine.xray.XrayBackend
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.awt.BorderLayout
import java.awt.Desktop
import java.awt.Dimension
import java.io.File
import java.io.IOException
import java.net.URI
import javax.swing.JButton
import javax.swing.JFrame
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JTextArea

/** The installed package, not the current repository, determines its notices. */
internal object AboutDialog {
    private const val REPOSITORY = "https://github.com/dpsmpx/DPpass"

    fun show(owner: JFrame, install: File, windows: Boolean, scope: CoroutineScope) {
        scope.launch(Edt) {
            val text = withContext(Dispatchers.IO) {
                val paths = listOf("NOTICES.txt", "geodata/NOTICE.txt") + if (windows) {
                    val legal = File(install, "runtime/legal")
                    val runtimeNotices = legal.walkTopDown()
                        .filter { it.isFile && !java.nio.file.Files.isSymbolicLink(it.toPath()) }
                        .map { it.relativeTo(install).invariantSeparatorsPath }
                        .sorted().toList()
                    listOf("runtime/bin/LICENSE.txt") + runtimeNotices.ifEmpty { listOf("runtime/legal/java.base/LICENSE") }
                } else {
                    emptyList()
                }
                paths.joinToString("\n\n") { path ->
                    val notice = try {
                        File(install, path).readText(Charsets.UTF_8).ifBlank { "Уведомление пустое / Empty notice" }
                    } catch (e: IOException) {
                        "Нет уведомления в комплекте / Missing package notice"
                    }
                    "$path\n$notice"
                }
            }
            val description = JTextArea(
                "DPpass ${DesktopGraph.VERSION} · dpsmpx\n" +
                    "VPN, прокси, подписки, маршрутизация и диагностика сети / VPN, proxy, subscriptions, routing and network diagnostics\n" +
                    "Xray-core ${XrayBackend.VERSION} · MPL-2.0\n" +
                    "© 2026 dpsmpx · Все права защищены / All rights reserved\n$REPOSITORY",
            ).apply {
                isEditable = false
                lineWrap = true
                wrapStyleWord = true
                isOpaque = false
            }
            val content = JPanel(BorderLayout(8, 8)).apply {
                add(description, BorderLayout.NORTH)
                add(
                    JScrollPane(
                        JTextArea(text).apply {
                            isEditable = false
                            caretPosition = 0
                            lineWrap = true
                            wrapStyleWord = true
                        },
                    ).apply { preferredSize = Dimension(640, 380) },
                    BorderLayout.CENTER,
                )
                add(
                    JPanel().apply {
                        add(
                            JButton("Репозиторий / Repository").apply {
                                addActionListener { open(owner, REPOSITORY) }
                            },
                        )
                        add(
                            JButton("Реестр лицензий / License register").apply {
                                addActionListener { open(owner, "$REPOSITORY/blob/HEAD/docs/legal/THIRD_PARTY_MATRIX.md") }
                            },
                        )
                    },
                    BorderLayout.SOUTH,
                )
            }
            JOptionPane.showMessageDialog(owner, content, "О программе / About", JOptionPane.PLAIN_MESSAGE)
        }
    }

    private fun open(owner: JFrame, url: String) {
        try {
            if (!Desktop.isDesktopSupported() || !Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
                throw IOException("Browser unavailable")
            }
            Desktop.getDesktop().browse(URI(url))
        } catch (_: Exception) {
            JOptionPane.showMessageDialog(owner, url, "Откройте ссылку / Open link", JOptionPane.INFORMATION_MESSAGE)
        }
    }
}

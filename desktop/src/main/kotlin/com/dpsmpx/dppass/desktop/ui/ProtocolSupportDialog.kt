package com.dpsmpx.dppass.desktop.ui

import com.dpsmpx.dppass.engine.ProtocolAvailability
import com.dpsmpx.dppass.engine.ProtocolSupportCatalog
import com.dpsmpx.dppass.engine.UdpSupport
import java.awt.BorderLayout
import java.awt.Dimension
import javax.swing.JFrame
import javax.swing.JLabel
import javax.swing.JOptionPane
import javax.swing.JPanel
import javax.swing.JScrollPane
import javax.swing.JTable
import javax.swing.table.DefaultTableModel

/** B1: справочная матрица без сетевых запросов и изменения настроек. */
internal object ProtocolSupportDialog {
    fun show(owner: JFrame) {
        val rows = ProtocolSupportCatalog.rows.map { row ->
            arrayOf<Any>(
                row.name,
                when (row.availability) {
                    ProtocolAvailability.PARTIAL -> "Частично"
                    ProtocolAvailability.UNAVAILABLE -> "Нет"
                },
                row.imports.joinToString(", ") { it.label }.ifEmpty { "Нет" },
                when (row.udp) {
                    UdpSupport.CAPABLE -> "Зависит от сервера"
                    UdpSupport.CONDITIONAL -> "Условно"
                    UdpSupport.TCP_ONLY -> "Только TCP"
                    UdpSupport.UNAVAILABLE -> "Нет"
                },
            )
        }.toTypedArray()
        val model = object : DefaultTableModel(rows, arrayOf<Any>("Протокол", "Ядро", "Импорт", "UDP приложений")) {
            override fun isCellEditable(row: Int, column: Int): Boolean = false
        }
        val table = JTable(model).apply {
            autoResizeMode = JTable.AUTO_RESIZE_OFF
            columnModel.getColumn(0).preferredWidth = 210
            columnModel.getColumn(1).preferredWidth = 90
            columnModel.getColumn(2).preferredWidth = 440
            columnModel.getColumn(3).preferredWidth = 150
        }
        val panel = JPanel(BorderLayout(0, 8)).apply {
            add(
                JLabel(
                    "<html>Подмножества реализации, не гарантия подключения. TLS, DNS, IPv4/IPv6 и сервер проверяются отдельно." +
                        "<br>Base64 может оборачивать текстовые форматы.</html>",
                ),
                BorderLayout.NORTH,
            )
            add(JScrollPane(table).apply { preferredSize = Dimension(820, 380) }, BorderLayout.CENTER)
        }
        JOptionPane.showMessageDialog(owner, panel, "Совместимость протоколов", JOptionPane.INFORMATION_MESSAGE)
    }
}

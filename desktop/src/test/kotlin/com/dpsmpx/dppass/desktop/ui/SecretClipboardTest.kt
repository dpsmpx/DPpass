package com.dpsmpx.dppass.desktop.ui

import java.awt.datatransfer.Clipboard
import java.awt.datatransfer.ClipboardOwner
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection
import java.awt.datatransfer.Transferable
import java.io.InputStream
import javax.swing.JPasswordField
import javax.swing.JTextArea
import javax.swing.SwingUtilities
import javax.swing.TransferHandler
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Пароли и журнал в буфере обмена (обзор 0.7.48, F-1): на Windows — с запретом истории и облачного буфера. */
class SecretClipboardTest {
    @Test
    fun onWindowsTextGoesWithHistoryAndCloudExclusionFormats() {
        val t = SecretClipboard.transferable("synthetic-password-01", windows = true)
        val flavors = t.transferDataFlavors.toList()
        assertEquals(DataFlavor.stringFlavor, flavors.first())
        assertEquals("synthetic-password-01", t.getTransferData(DataFlavor.stringFlavor))
        val marks = flavors.drop(1)
        assertEquals(3, marks.size)
        // Каждый вид данных — ровно тот формат Windows, имя которого регистрирует AWT.
        assertEquals(SecretClipboard.WINDOWS_FORMATS, marks.map { SecretClipboard.natives(it).single() })
        // DWORD 0: «не в историю», «не в облако».
        for (m in marks) {
            assertContentEquals(ByteArray(4), (t.getTransferData(m) as InputStream).readBytes(), m.mimeType)
        }
    }

    @Test
    fun elsewhereOnlyText() {
        // Как у AWT по умолчанию (StringSelection): только текст, форматов Windows нет.
        val t = SecretClipboard.transferable("synthetic-password-01", windows = false)
        assertEquals("synthetic-password-01", t.getTransferData(DataFlavor.stringFlavor))
        assertTrue(t.transferDataFlavors.none { "x-dppass-clipboard" in it.mimeType })
    }

    @Test
    fun unavailableClipboardNeverRetriesWithUnmarkedText() {
        var attempts = 0
        val blocked = object : Clipboard("busy") {
            override fun setContents(contents: Transferable?, owner: ClipboardOwner?) {
                attempts++
                assertEquals(3, contents!!.transferDataFlavors.count { "x-dppass-clipboard" in it.mimeType })
                throw IllegalStateException("busy")
            }
        }
        assertEquals(SecretClipboard.CopyResult.UNAVAILABLE, SecretClipboard.copy("secret", blocked, true))
        assertEquals(SecretClipboard.CopyResult.EMPTY, SecretClipboard.copy("", blocked, true))
        assertEquals(1, attempts)
    }

    @Test
    fun selectionCopyUsesMarkedTransferAndRejectsMove() {
        SwingUtilities.invokeAndWait {
            val area = JTextArea("prefix secret suffix").apply { isEditable = false }
            SecretClipboard.protectSelection(area, windows = true)
            area.select(7, 13)
            val clipboard = Clipboard("selection")
            area.transferHandler.exportToClipboard(area, clipboard, TransferHandler.COPY)
            assertEquals("secret", clipboard.getData(DataFlavor.stringFlavor))
            assertEquals(3, clipboard.availableDataFlavors.count { "x-dppass-clipboard" in it.mimeType })
            clipboard.setContents(StringSelection("sentinel"), null)
            area.transferHandler.exportToClipboard(area, clipboard, TransferHandler.MOVE)
            assertEquals("sentinel", clipboard.getData(DataFlavor.stringFlavor))
            assertEquals("prefix secret suffix", area.text)
            area.select(0, 0)
            area.transferHandler.exportToClipboard(area, clipboard, TransferHandler.COPY)
            assertEquals("sentinel", clipboard.getData(DataFlavor.stringFlavor))
            assertFalse(area.dragEnabled)
        }
    }

    @Test
    fun maskedPasswordSelectionCannotReplaceClipboard() {
        SwingUtilities.invokeAndWait {
            val password = JPasswordField("secret").apply {
                isEditable = false
                echoChar = '*'
            }
            SecretClipboard.protectSelection(password, windows = true)
            password.selectAll()
            val clipboard = Clipboard("masked")
            clipboard.setContents(StringSelection("sentinel"), null)
            password.transferHandler.exportToClipboard(password, clipboard, TransferHandler.COPY)
            assertEquals("sentinel", clipboard.getData(DataFlavor.stringFlavor))
        }
    }

    @Test
    fun copyPutsTextIntoTheGivenClipboard() {
        val clipboard = Clipboard("тест")
        assertEquals(
            SecretClipboard.CopyResult.COPIED,
            SecretClipboard.copy("synthetic-password-01", clipboard, windows = true),
        )
        assertEquals("synthetic-password-01", clipboard.getData(DataFlavor.stringFlavor))
        assertEquals(3, clipboard.availableDataFlavors.count { "x-dppass-clipboard" in it.mimeType }, "текст и три формата запрета")
        assertFalse(SecretClipboard.transferable("x", windows = true).isDataFlavorSupported(DataFlavor.imageFlavor))
    }
}

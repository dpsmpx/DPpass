package com.dpsmpx.dppass.app

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DptsReportArchiveTest {
    private fun withArchive(block: (File, DptsReportArchive) -> Unit) {
        val directory = Files.createTempDirectory("dpts-report-test").toFile()
        try { block(directory, DptsReportArchive(directory)) } finally { directory.deleteRecursively() }
    }

    @Test fun retainsTextAndCsvAcrossInstancesAndDeletesOnlySelectedSnapshot() = withArchive { dir, archive ->
        assertTrue(archive.save("Отчёт №1", "method,outcome\r\nplain,ok\r\n", 1))
        assertTrue(archive.save("Second report", null, 2))
        val reopened = DptsReportArchive(dir)
        val records = requireNotNull(reopened.list())
        assertEquals(listOf("Second report", "Отчёт №1"), records.map { it.report })
        assertEquals("method,outcome\r\nplain,ok\r\n", records[1].csv)
        assertFalse(reopened.delete(records[1].copy(report = "different")))
        assertTrue(reopened.delete(records[1]))
        assertEquals(listOf(records[0]), reopened.list())
    }

    @Test fun exportPreservesIndependentTextCsvAndUtf8Lengths() = withArchive { dir, archive ->
        assertTrue(archive.save("Отчёт\n=== END RECORD ===", "a,b\r\n1,2\r\n", 1))
        assertTrue(archive.save("second", null, 2))
        assertTrue(archive.save("damaged", null, 3))
        val bad = requireNotNull(archive.list()).first()
        File(dir, bad.id + ".report").writeBytes(byteArrayOf(1))
        val inventory = requireNotNull(archive.inventory())
        val exported = requireNotNull(archive.exportSnapshot(inventory))
        assertTrue(exported.contains("records=2 damaged=1 blocked=0"))
        assertTrue(exported.contains("report_utf8_bytes=6\nsecond\ncsv_utf8_bytes=0\n"))
        val first = inventory.records.last()
        assertTrue(
            exported.contains(
                "report_utf8_bytes=${first.report.encodeToByteArray().size}\n${first.report}\n" +
                    "csv_utf8_bytes=${first.csv!!.encodeToByteArray().size}\n${first.csv}",
            ),
        )
        assertTrue(!exported.contains(bad.id))
        assertEquals(inventory, archive.inventory())
    }

    @Test fun exportRejectsChangedOrEmptyInventory() = withArchive { _, archive ->
        assertEquals(null, archive.exportSnapshot(requireNotNull(archive.inventory())))
        assertTrue(archive.save("one", null, 1))
        val old = requireNotNull(archive.inventory())
        assertTrue(archive.save("two", null, 2))
        assertEquals(null, archive.exportSnapshot(old))
        val latest = requireNotNull(archive.inventory())
        assertTrue(archive.delete(latest.records.last()))
        assertEquals(null, archive.exportSnapshot(latest))
    }

    @Test fun fullArchiveNeverEvictsAndOversizedFieldsAreRefused() = withArchive { _, archive ->
        assertFalse(archive.save("", null))
        assertFalse(archive.save("я".repeat(DptsReportArchive.MAX_FIELD_BYTES), null))
        assertFalse(archive.save("report", "x".repeat(DptsReportArchive.MAX_FIELD_BYTES + 1)))
        repeat(DptsReportArchive.MAX_RECORDS) { assertTrue(archive.save("report $it", null, it + 1L)) }
        val before = requireNotNull(archive.list())
        assertFalse(archive.save("extra", null))
        assertEquals(before, archive.list())
        assertTrue(archive.delete(before.last()))
        assertTrue(archive.save("extra", null))
    }

    @Test fun corruptAndForeignRecordsCannotBeOpenedOrDeletedAsValid() = withArchive { dir, archive ->
        assertTrue(archive.save("valid", "csv", 1))
        val record = requireNotNull(archive.list()).single()
        val file = File(dir, record.id + ".report")
        file.writeBytes(file.readBytes() + byteArrayOf(0))
        assertTrue(requireNotNull(archive.list()).isEmpty())
        assertFalse(archive.delete(record))
        assertTrue(file.exists())
        val unrelated = File(dir, "subscription.json").apply { writeText("keep") }
        assertFalse(archive.delete(record.copy(id = "../subscription")))
        assertTrue(unrelated.exists())
    }

    @Test fun damagedEntriesRemainVisibleAndCanBeExplicitlyRemoved() = withArchive { dir, archive ->
        assertTrue(archive.save("first", "csv", 1))
        assertTrue(archive.save("keep", null, 2))
        val first = requireNotNull(archive.list()).last()
        val file = File(dir, first.id + ".report")
        file.writeBytes(byteArrayOf(1, 2, 3))
        val inventory = requireNotNull(archive.inventory())
        assertEquals(2, inventory.occupied)
        assertEquals(listOf("keep"), inventory.records.map { it.report })
        val damaged = inventory.damaged.single()
        assertEquals(first.id, damaged.id)
        assertEquals(3, damaged.bytes)
        assertTrue(archive.deleteDamaged(damaged))
        assertEquals(1, requireNotNull(archive.inventory()).occupied)
        assertFalse(file.exists())
    }

    @Test fun changedOrRestoredDamagedEntryCannotBeDeleted() = withArchive { dir, archive ->
        assertTrue(archive.save("valid", null, 1))
        val record = requireNotNull(archive.list()).single()
        val file = File(dir, record.id + ".report")
        val good = file.readBytes()
        file.writeBytes(byteArrayOf(1))
        val damaged = requireNotNull(archive.inventory()).damaged.single()
        file.writeBytes(byteArrayOf(2))
        assertFalse(archive.deleteDamaged(damaged))
        file.writeBytes(good)
        assertFalse(archive.deleteDamaged(damaged))
        assertEquals(listOf(record), archive.list())
    }

    @Test fun emptyDamagedEntryFreesAFullArchiveSlot() = withArchive { dir, archive ->
        repeat(DptsReportArchive.MAX_RECORDS) { assertTrue(archive.save("report $it", null, it + 1L)) }
        val record = requireNotNull(archive.list()).last()
        File(dir, record.id + ".report").writeBytes(byteArrayOf())
        assertFalse(archive.save("new", null))
        val inventory = requireNotNull(archive.inventory())
        assertEquals(DptsReportArchive.MAX_RECORDS, inventory.occupied)
        assertEquals(0, inventory.damaged.single().bytes)
        assertTrue(archive.deleteDamaged(inventory.damaged.single()))
        assertTrue(archive.save("new", null))
    }

    @Test fun foreignAndLinkedFilesAreNotRecoveryTargets() = withArchive { dir, archive ->
        assertTrue(archive.save("valid", null, 1))
        val record = requireNotNull(archive.list()).single()
        val file = File(dir, record.id + ".report")
        val foreign = File(dir, "subscription.json").apply { writeText("keep") }
        file.writeBytes(byteArrayOf(1))
        val damaged = requireNotNull(archive.inventory()).damaged.single()
        assertFalse(archive.deleteDamaged(damaged.copy(id = "../subscription")))
        assertTrue(file.delete())
        Files.createSymbolicLink(file.toPath(), foreign.toPath())
        val inventory = requireNotNull(archive.inventory())
        assertEquals(1, inventory.blocked)
        assertTrue(inventory.damaged.isEmpty())
        assertFalse(archive.deleteDamaged(damaged))
        assertEquals("keep", foreign.readText())
    }

    @Test fun oversizedFilesAreCountedButNeverReadOrRemoved() = withArchive { dir, archive ->
        assertTrue(archive.save("valid", null, 1))
        val record = requireNotNull(archive.list()).single()
        val file = File(dir, record.id + ".report")
        file.writeBytes(ByteArray(2 * DptsReportArchive.MAX_FIELD_BYTES + 21))
        val inventory = requireNotNull(archive.inventory())
        assertEquals(1, inventory.occupied)
        assertEquals(1, inventory.blocked)
        assertTrue(inventory.damaged.isEmpty())
        assertTrue(file.exists())
    }
}

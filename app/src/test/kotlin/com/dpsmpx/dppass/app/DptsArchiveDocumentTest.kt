package com.dpsmpx.dppass.app

import java.io.ByteArrayInputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class DptsArchiveDocumentTest {
    private val id = "00000000-0000-4000-8000-00000000000a"
    private val report = "Отчёт\r\n=== END RECORD ===\n"
    private val csv = "name,value\r\nтест,1\r\n"
    private val record = DptsReportArchive.Record(id, 17, report, csv)
    private val snapshot = DptsArchiveDocument.Snapshot(listOf(record), damaged = 1, blocked = 2)

    @Test fun readsExistingByteFramedV1ExportAcrossShortReads() {
        val original = "DPpass DPTS archive export v1\n" +
            "records=1 damaged=1 blocked=2\n" +
            "Archived snapshots only; not a diagnostic result or training input.\n\n" +
            "=== RECORD $id saved_epoch_ms=17 ===\n" +
            "report_utf8_bytes=31\n$report\n" +
            "csv_utf8_bytes=24\n$csv\n" +
            "=== END RECORD ===\n"
        val input = object : ByteArrayInputStream(original.encodeToByteArray()) {
            override fun read(bytes: ByteArray, offset: Int, length: Int): Int =
                super.read(bytes, offset, minOf(length, 3))
        }
        assertEquals(snapshot, DptsArchiveDocument.read(input))
        assertEquals(original, DptsArchiveDocument.encode(snapshot))
    }

    @Test fun readsFullInventoryAndFieldsAtByteLimit() {
        val limit = DptsReportArchive.MAX_FIELD_BYTES
        val records = List(DptsReportArchive.MAX_RECORDS) { index ->
            record.copy(
                id = "00000000-0000-4000-8000-0000000000${index.toString().padStart(2, '0')}",
                time = Long.MAX_VALUE - index,
                report = "я".repeat(limit / 2),
                csv = if (index == 0) "x".repeat(limit) else null,
            )
        }
        val full = DptsArchiveDocument.Snapshot(records, damaged = 0, blocked = 0)
        assertEquals(full, read(DptsArchiveDocument.encode(full)))
    }

    @Test fun rejectsMalformedFramingAndCounts() {
        val valid = DptsArchiveDocument.encode(snapshot)
        val invalid = listOf(
            valid.replace("export v1", "export v2"),
            valid.replace("records=1", "records=0"),
            valid.replace("blocked=2", "blocked=19"),
            valid.replace(id, id.uppercase()),
            valid.replace("epoch_ms=17", "epoch_ms=9223372036854775808"),
            valid.replace("csv_utf8_bytes=24", "csv_utf8_bytes=131073"),
            valid.replace("csv_utf8_bytes=24", "csv_utf8_bytes=024"),
            valid.dropLast(1),
            valid + "\n",
            "x".repeat(513) + "\n",
        )
        invalid.forEach { assertNull(read(it), it.take(100)) }
    }

    @Test fun rejectsDuplicateRecordsBlankReportsAndMalformedUtf8() {
        assertNull(read(DptsArchiveDocument.encode(snapshot.copy(records = listOf(record, record.copy(time = 18))))))
        assertNull(read(DptsArchiveDocument.encode(snapshot.copy(records = listOf(record.copy(report = " \n"))))))
        val valid = DptsArchiveDocument.encode(snapshot).encodeToByteArray()
        val start = valid.indexOf(report.encodeToByteArray()[0])
        valid[start] = 0xff.toByte()
        assertNull(DptsArchiveDocument.read(valid.inputStream()))
    }

    private fun read(text: String): DptsArchiveDocument.Snapshot? = DptsArchiveDocument.read(text.byteInputStream())
}

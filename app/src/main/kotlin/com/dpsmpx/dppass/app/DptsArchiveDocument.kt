package com.dpsmpx.dppass.app

import java.io.IOException
import java.io.InputStream

/** Переносимый снимок архива DPTS. Результат чтения пригоден для просмотра и явного копирования. */
internal object DptsArchiveDocument {
    data class Snapshot(val records: List<DptsReportArchive.Record>, val damaged: Int, val blocked: Int)

    private const val HEADER = "DPpass DPTS archive export v1"
    private const val NOTICE = "Archived snapshots only; not a diagnostic result or training input."
    private const val END_RECORD = "=== END RECORD ==="
    private const val MAX_HEADER_BYTES = 512
    private val counts = Regex("records=(0|[1-9][0-9]?) damaged=(0|[1-9][0-9]?) blocked=(0|[1-9][0-9]?)")
    private val recordHeader = Regex("=== RECORD (${DptsReportArchive.ID_PATTERN}) saved_epoch_ms=([1-9][0-9]{0,18}) ===")
    private val fieldLength = Regex("(0|[1-9][0-9]{0,5})")

    fun encode(snapshot: Snapshot): String = buildString {
        appendLine(HEADER)
        appendLine("records=${snapshot.records.size} damaged=${snapshot.damaged} blocked=${snapshot.blocked}")
        appendLine(NOTICE)
        for (record in snapshot.records) {
            appendLine()
            appendLine("=== RECORD ${record.id} saved_epoch_ms=${record.time} ===")
            appendLine("report_utf8_bytes=${record.report.encodeToByteArray().size}")
            appendLine(record.report)
            appendLine("csv_utf8_bytes=${record.csv?.encodeToByteArray()?.size ?: 0}")
            appendLine(record.csv.orEmpty())
            appendLine(END_RECORD)
        }
    }

    fun read(source: InputStream): Snapshot? = try {
        val input = source.buffered()
        require(input.header() == HEADER)
        val (recordCount, damagedCount, blockedCount) = requireNotNull(counts.matchEntire(input.header())).destructured
        val count = recordCount.toInt()
        val damaged = damagedCount.toInt()
        val blocked = blockedCount.toInt()
        require(count > 0 && count + damaged + blocked <= DptsReportArchive.MAX_RECORDS)
        require(input.header() == NOTICE)
        val ids = mutableSetOf<String>()
        val records = List(count) {
            require(input.header().isEmpty())
            val (id, time) = requireNotNull(recordHeader.matchEntire(input.header())).destructured
            require(ids.add(id))
            val timestamp = time.toLong()
            val report = input.field("report_utf8_bytes")
            require(report.isNotBlank())
            val csv = input.field("csv_utf8_bytes").ifEmpty { null }
            require(input.header() == END_RECORD)
            DptsReportArchive.Record(id, timestamp, report, csv)
        }
        require(input.read() == -1)
        Snapshot(records, damaged, blocked)
    } catch (_: IllegalArgumentException) {
        null
    } catch (_: IOException) {
        null
    }

    private fun InputStream.header(): String {
        val text = StringBuilder()
        repeat(MAX_HEADER_BYTES) {
            val value = read()
            if (value == '\n'.code) return text.toString()
            require(value in 32..126)
            text.append(value.toChar())
        }
        throw IllegalArgumentException("archive header too long")
    }

    private fun InputStream.field(key: String): String {
        val line = header()
        val prefix = "$key="
        require(line.startsWith(prefix))
        val length = line.removePrefix(prefix)
        require(fieldLength.matches(length))
        val size = length.toInt()
        require(size <= DptsReportArchive.MAX_FIELD_BYTES)
        // A payload may contain newlines and even the record delimiter itself.
        val bytes = ByteArray(size)
        var offset = 0
        while (offset < size) {
            val count = read(bytes, offset, size - offset)
            require(count > 0)
            offset += count
        }
        require(header().isEmpty())
        return bytes.decodeToString(throwOnInvalidSequence = true)
    }
}

package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.MessageDigest
import java.util.UUID

/** Explicitly saved snapshots only. Archived text cannot be restored as live evidence. */
internal class DptsReportArchive(private val directory: File) {
    data class Record(val id: String, val time: Long, val report: String, val csv: String?)
    data class Damaged(val id: String, val bytes: Int, val sha256: String)
    data class Inventory(val records: List<Record>, val damaged: List<Damaged>, val blocked: Int) {
        val occupied: Int get() = records.size + damaged.size + blocked
    }

    private fun directoryReady(create: Boolean): Boolean {
        val path = directory.toPath()
        if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS) && create) directory.mkdirs()
        return Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)
    }

    private fun paths(): List<File>? {
        if (Files.notExists(directory.toPath(), LinkOption.NOFOLLOW_LINKS)) return emptyList()
        if (!directoryReady(false)) return null
        return Files.newDirectoryStream(directory.toPath()).use { stream ->
            val files = mutableListOf<File>()
            for (path in stream) {
                if (!NAME.matches(path.fileName.toString())) continue
                if (files.size == MAX_RECORDS) return null
                files += path.toFile()
            }
            files
        }
    }

    // Read only a regular file, without following links, with an actual bytes-read bound.
    // Empty files are valid inputs for recovery, but never valid reports.
    private fun readRaw(file: File): ByteArray? {
        if (!NAME.matches(file.name) || !Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS)) return null
        if (file.length() !in 0L..MAX_RECORD_BYTES.toLong()) return null
        return runCatching {
            Files.newInputStream(file.toPath(), LinkOption.NOFOLLOW_LINKS).use { input ->
                val out = ByteArrayOutputStream()
                val buffer = ByteArray(8192)
                while (out.size() <= MAX_RECORD_BYTES) {
                    val n = input.read(buffer, 0, minOf(buffer.size, MAX_RECORD_BYTES + 1 - out.size()))
                    if (n < 0) break
                    if (n == 0) return null
                    out.write(buffer, 0, n)
                }
                out.toByteArray().takeIf { it.size <= MAX_RECORD_BYTES }
            }
        }.getOrNull()
    }

    private fun decode(file: File): Record? = readRaw(file)?.let { decode(file, it) }

    private fun decode(file: File, raw: ByteArray): Record? {
        return runCatching {
            DataInputStream(ByteArrayInputStream(raw)).use { input ->
                require(input.readInt() == MAGIC)
                val time = input.readLong()
                require(time > 0)
                fun field(nullable: Boolean): String? {
                    val count = input.readInt()
                    if (nullable && count == -1) return null
                    require(count in 1..MAX_FIELD_BYTES && count <= input.available())
                    val bytes = ByteArray(count)
                    input.readFully(bytes)
                    return bytes.decodeToString(throwOnInvalidSequence = true)
                }
                val report = requireNotNull(field(false))
                val csv = field(true)
                require(input.available() == 0 && report.isNotBlank())
                Record(file.name.removeSuffix(".report"), time, report, csv)
            }
        }.getOrNull()
    }

    private fun damaged(file: File, raw: ByteArray): Damaged =
        Damaged(
            file.name.removeSuffix(".report"), raw.size,
            MessageDigest.getInstance("SHA-256").digest(raw).joinToString("") { "%02x".format(it.toInt() and 255) },
        )

    fun inventory(): Inventory? = synchronized(lock) {
        runCatching {
            val files = paths() ?: return@synchronized null
            val records = mutableListOf<Record>()
            val corrupt = mutableListOf<Damaged>()
            var blocked = 0
            for (file in files) {
                val raw = readRaw(file)
                if (raw == null) {
                    blocked++
                    continue
                }
                val record = decode(file, raw)
                if (record != null) {
                    records += record
                } else {
                    corrupt += damaged(file, raw)
                }
            }
            Inventory(
                records.sortedWith(compareByDescending<Record> { it.time }.thenBy { it.id }),
                corrupt.sortedBy { it.id }, blocked,
            )
        }.getOrNull()
    }

    /** Export an exact, explicitly reviewed inventory as independent records, never live evidence. */
    fun exportSnapshot(expected: Inventory): String? = synchronized(lock) {
        if (expected.records.isEmpty()) return@synchronized null
        val current = inventory() ?: return@synchronized null
        if (current != expected) return@synchronized null
        buildString {
            append("DPpass DPTS archive export v1\n")
            append("records=${current.records.size} damaged=${current.damaged.size} blocked=${current.blocked}\n")
            append("Archived snapshots only; not a diagnostic result or training input.\n")
            for (record in current.records) {
                val reportBytes = record.report.encodeToByteArray().size
                val csvBytes = record.csv?.encodeToByteArray()?.size ?: 0
                append("\n=== RECORD ${record.id} saved_epoch_ms=${record.time} ===\n")
                append("report_utf8_bytes=$reportBytes\n")
                append(record.report)
                append("\ncsv_utf8_bytes=$csvBytes\n")
                record.csv?.let { append(it) }
                append("\n=== END RECORD ===\n")
            }
        }
    }

    fun deleteDamaged(expected: Damaged): Boolean = synchronized(lock) {
        runCatching {
            val name = expected.id + ".report"
            if (!NAME.matches(name) || !directoryReady(false)) return@synchronized false
            val file = File(directory, name)
            val raw = readRaw(file) ?: return@synchronized false
            // A formerly corrupt entry may now be valid or changed. Never remove it then.
            decode(file, raw) == null && damaged(file, raw) == expected &&
                Files.isRegularFile(file.toPath(), LinkOption.NOFOLLOW_LINKS) &&
                Files.deleteIfExists(file.toPath())
        }.getOrDefault(false)
    }

    fun list(): List<Record>? = synchronized(lock) {
        runCatching {
            paths()?.mapNotNull(::decode)?.sortedWith(compareByDescending<Record> { it.time }.thenBy { it.id })
        }.getOrNull()
    }

    fun save(report: String, csv: String?, time: Long = Clock.SYSTEM.nowMillis()): Boolean = synchronized(lock) {
        runCatching {
            if (report.isBlank() || time <= 0 || report.length > MAX_FIELD_BYTES ||
                (csv != null && (csv.isBlank() || csv.length > MAX_FIELD_BYTES))
            ) {
                return@synchronized false
            }
            val text = report.encodeToByteArray()
            val matrix = csv?.encodeToByteArray()
            if (text.size !in 1..MAX_FIELD_BYTES || (matrix != null && matrix.size !in 1..MAX_FIELD_BYTES)) return@synchronized false
            if (!directoryReady(true) || (paths()?.size ?: MAX_RECORDS) >= MAX_RECORDS) return@synchronized false
            val id = UUID.randomUUID().toString()
            val destination = File(directory, "$id.report")
            if (!Files.notExists(destination.toPath(), LinkOption.NOFOLLOW_LINKS)) return@synchronized false
            val out = ByteArrayOutputStream()
            DataOutputStream(out).use { data ->
                data.writeInt(MAGIC)
                data.writeLong(time)
                data.writeInt(text.size)
                data.write(text)
                data.writeInt(matrix?.size ?: -1)
                matrix?.let { data.write(it) }
            }
            ModelSnapshotFile.replace(destination, out.toByteArray())
        }.getOrDefault(false)
    }

    fun delete(record: Record): Boolean = synchronized(lock) {
        runCatching {
            val name = record.id + ".report"
            if (!NAME.matches(name) || !directoryReady(false)) return@synchronized false
            val file = File(directory, name)
            decode(file) == record && Files.deleteIfExists(file.toPath())
        }.getOrDefault(false)
    }

    companion object {
        const val MAX_RECORDS = 20
        const val MAX_FIELD_BYTES = 128 * 1024
        private const val MAX_RECORD_BYTES = 20 + 2 * MAX_FIELD_BYTES
        private const val MAGIC = 0x44505231 // DPR1
        private val NAME = Regex("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\.report")
        private val lock = Any()
    }
}

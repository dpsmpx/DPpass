package com.dpsmpx.dppass.app

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortableArchiveDocumentTest {
    @Test
    fun boundedReadRejectsExtraByteAndEmptyInput() {
        val bytes = ByteArray(19) { it.toByte() }
        assertContentEquals(bytes, PortableArchiveDocument.read(ByteArrayInputStream(bytes), 19))
        assertNull(PortableArchiveDocument.read(ByteArrayInputStream(bytes), 18))
        assertNull(PortableArchiveDocument.read(ByteArrayInputStream(byteArrayOf()), 19))
    }

    @Test
    fun importRejectsInvalidBulkReadCountsAfterValidPrefix() {
        for (bad in listOf(-2, Int.MIN_VALUE, 8193, Int.MAX_VALUE)) {
            val stream = object : InputStream() {
                private var first = true

                override fun read(): Int = error("must not fall back")

                override fun read(b: ByteArray, off: Int, len: Int): Int {
                    if (first) {
                        first = false
                        b[off] = 7
                        return 1
                    }
                    return bad
                }
            }
            assertNull(PortableArchiveDocument.read(stream, 20_000))
        }
    }

    @Test
    fun importRejectsInvalidSingleByteFallbackAfterValidPrefix() {
        for (bad in listOf(-2, Int.MIN_VALUE, 256, Int.MAX_VALUE)) {
            val stream = object : InputStream() {
                private var first = true

                override fun read(): Int {
                    if (!first) return bad
                    first = false
                    return 7
                }

                override fun read(b: ByteArray, off: Int, len: Int): Int = 0
            }
            assertNull(PortableArchiveDocument.read(stream, 19))
        }
    }

    @Test
    fun exportVerifiesBytesOnlyAfterOutputIsClosed() {
        val bytes = ByteArray(20_001) { it.toByte() }
        var closed = false
        val output = object : ByteArrayOutputStream() {
            override fun close() {
                closed = true
                super.close()
            }
        }
        val result = PortableArchiveDocument.writeVerified(bytes, { output }, {
            assertTrue(closed)
            ByteArrayInputStream(output.toByteArray())
        })
        assertEquals(PortableArchiveDocument.WriteResult.VERIFIED, result)
        assertContentEquals(bytes, output.toByteArray())
    }

    @Test
    fun exportRejectsTruncationTrailingDataAndCorruption() {
        val bytes = byteArrayOf(1, 2, 3)
        for (actual in listOf(byteArrayOf(), byteArrayOf(1, 2), bytes + 4.toByte(), byteArrayOf(1, 9, 3))) {
            val result = PortableArchiveDocument.writeVerified(
                bytes, { ByteArrayOutputStream() }, { ByteArrayInputStream(actual) },
            )
            assertEquals(PortableArchiveDocument.WriteResult.READBACK_UNCONFIRMED, result)
        }
    }

    @Test
    fun exportDistinguishesFailedWriteFromUnconfirmedReadback() {
        val bytes = byteArrayOf(1, 2, 3)
        val failed = object : OutputStream() {
            override fun write(b: Int) = Unit
            override fun close(): Unit = throw IOException("fixture")
        }
        for (openOutput in listOf<() -> OutputStream?>({ null }, { throw IOException("fixture") }, { failed })) {
            val result = PortableArchiveDocument.writeVerified(bytes, openOutput) { error("must not read") }
            assertEquals(PortableArchiveDocument.WriteResult.WRITE_UNCONFIRMED, result)
        }
        for (openInput in listOf<() -> InputStream?>({ null }, { throw IOException("fixture") })) {
            val result = PortableArchiveDocument.writeVerified(bytes, { ByteArrayOutputStream() }, openInput)
            assertEquals(PortableArchiveDocument.WriteResult.READBACK_UNCONFIRMED, result)
        }
        assertEquals(
            PortableArchiveDocument.WriteResult.WRITE_UNCONFIRMED,
            PortableArchiveDocument.writeVerified(byteArrayOf(), { error("must not write") }, { error("must not read") }),
        )
    }

    @Test
    fun exportReadbackSupportsZeroLengthProviderReads() {
        val bytes = byteArrayOf(0, -1, 3)
        val delegate = ByteArrayInputStream(bytes)
        val stream = object : InputStream() {
            override fun read(): Int = delegate.read()
            override fun read(b: ByteArray, off: Int, len: Int): Int = 0
        }
        assertEquals(
            PortableArchiveDocument.WriteResult.VERIFIED,
            PortableArchiveDocument.writeVerified(bytes, { ByteArrayOutputStream() }, { stream }),
        )
    }

    @Test
    fun zeroLengthProviderReadDoesNotSpin() {
        val delegate = ByteArrayInputStream(byteArrayOf(1, 2, 3))
        val stream = object : InputStream() {
            override fun read(): Int = delegate.read()
            override fun read(b: ByteArray, off: Int, len: Int): Int = 0
        }
        assertContentEquals(byteArrayOf(1, 2, 3), PortableArchiveDocument.read(stream, 3))
        assertNull(
            PortableArchiveDocument.read(
                object : InputStream() {
                    override fun read(): Int = 1
                    override fun read(b: ByteArray, off: Int, len: Int): Int = 0
                },
                3,
            ),
        )
    }
}

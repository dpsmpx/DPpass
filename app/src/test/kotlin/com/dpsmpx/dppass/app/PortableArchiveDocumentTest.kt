package com.dpsmpx.dppass.app

import java.io.ByteArrayInputStream
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertNull

class PortableArchiveDocumentTest {
    @Test
    fun boundedReadRejectsExtraByteAndEmptyInput() {
        val bytes = ByteArray(19) { it.toByte() }
        assertContentEquals(bytes, PortableArchiveDocument.read(ByteArrayInputStream(bytes), 19))
        assertNull(PortableArchiveDocument.read(ByteArrayInputStream(bytes), 18))
        assertNull(PortableArchiveDocument.read(ByteArrayInputStream(byteArrayOf()), 19))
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

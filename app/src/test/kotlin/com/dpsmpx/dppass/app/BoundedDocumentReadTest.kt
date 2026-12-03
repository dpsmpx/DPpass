package com.dpsmpx.dppass.app

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.io.ByteArrayInputStream

class BoundedDocumentReadTest {
    @Test
    fun acceptsTheExactLimitEvenWithShortReads() {
        val bytes = "document".encodeToByteArray()
        val input = object : ByteArrayInputStream(bytes) {
            override fun read(b: ByteArray, off: Int, len: Int): Int = super.read(b, off, minOf(len, 2))
        }

        assertArrayEquals(bytes, input.readWithin(bytes.size))
    }

    @Test
    fun treatsAnEmptyStreamAsEmptyData() {
        assertArrayEquals(byteArrayOf(), byteArrayOf().inputStream().readWithin(0))
    }

    @Test
    fun consumesOnlyOneExtraByteWhenRejectingOversizeInput() {
        val input = byteArrayOf(1, 2, 3, 4).inputStream()

        assertNull(input.readWithin(2))
        assertEquals(1, input.available())
    }

    @Test
    fun rejectsANonProgressingStream() {
        val input = object : ByteArrayInputStream(byteArrayOf(1)) {
            override fun read(b: ByteArray, off: Int, len: Int): Int = 0
        }

        assertNull(input.readWithin(1))
    }

    @Test
    fun decodesUtf8WithAnOptionalBomAndRejectsMalformedBytes() {
        val text = "Сервер"
        val bytes = "\uFEFF$text".encodeToByteArray()

        assertEquals(text, bytes.inputStream().readUtf8Document(bytes.size))
        assertNull(bytes.inputStream().readUtf8Document(bytes.size - 1))
        assertNull(byteArrayOf(0xc3.toByte(), 0x28).inputStream().readUtf8Document(2))
    }
}

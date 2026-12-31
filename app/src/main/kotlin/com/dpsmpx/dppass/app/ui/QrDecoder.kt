package com.dpsmpx.dppass.app.ui

import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.NotFoundException
import com.google.zxing.ReaderException
import com.google.zxing.qrcode.QRCodeReader

/** Только QR. У каждого вызова свой считыватель и своя матрица (D-201). */
internal object QrDecoder {
    private val thorough = mapOf(DecodeHintType.TRY_HARDER to true)

    fun frame(bitmap: BinaryBitmap): String = read(bitmap, emptyMap())

    fun picture(bitmap: BinaryBitmap): String = read(bitmap, thorough)

    private fun read(bitmap: BinaryBitmap, hints: Map<DecodeHintType, Boolean>): String {
        if (Thread.currentThread().isInterrupted) throw NotFoundException.getNotFoundInstance()
        val reader = QRCodeReader()
        return try {
            reader.decode(bitmap, hints).text
        } catch (_: ReaderException) {
            // Для светлого QR на тёмном фоне инвертируем уже вычисленную матрицу.
            if (Thread.currentThread().isInterrupted) throw NotFoundException.getNotFoundInstance()
            bitmap.blackMatrix.flip()
            reader.decode(bitmap, hints).text
        }
    }
}

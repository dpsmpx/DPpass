package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnBundleText
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter
import java.awt.image.BufferedImage
import java.io.IOException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import javax.imageio.ImageIO

/** Offline, explicit file output of already encrypted text only.
 * Never writes a password or cleartext token, never overwrites a file.
 */
internal object RelayBundleQr {
    const val SIZE = 768

    fun image(text: String): BufferedImage? {
        if (text.length > PersonalVpnBundleText.MAX_QR_TEXT || PersonalVpnBundleText.role(text) == null) return null
        val matrix = try {
            QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, SIZE, SIZE, mapOf(EncodeHintType.MARGIN to 4))
        } catch (_: Exception) { return null }
        return BufferedImage(SIZE, SIZE, BufferedImage.TYPE_INT_RGB).apply {
            val row = IntArray(SIZE)
            for (y in 0 until SIZE) {
                for (x in 0 until SIZE) row[x] = if (matrix[x, y]) 0 else 0xffffff
                // TYPE_INT_RGB хранит 0xRRGGBB напрямую, без преобразования цвета каждого пикселя.
                raster.setDataElements(0, y, SIZE, 1, row)
            }
        }
    }

    fun write(text: String, path: Path): Boolean {
        val image = image(text) ?: return false
        if (!path.fileName.toString().endsWith(".png", ignoreCase = true)) return false
        var created = false
        return try {
            Files.newOutputStream(path, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE).use { output ->
                created = true
                if (!ImageIO.write(image, "png", output)) throw IOException("PNG unavailable")
            }
            true
        } catch (_: IOException) {
            if (created) try { Files.deleteIfExists(path) } catch (_: IOException) { }
            false
        }
    }
}

package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnBundleText
import com.google.zxing.BinaryBitmap
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeReader
import java.nio.file.Files
import java.util.Base64
import javax.imageio.ImageIO
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RelayBundleQrTest {
    @Test fun encryptedEnvelopeQrRoundTripAndNoOverwrite() {
        val payload = Base64.getUrlEncoder().withoutPadding().encodeToString(
            "DPPSUB01".encodeToByteArray() + ByteArray(1200) { it.toByte() },
        )
        val dir = Files.createTempDirectory("dppass-bundle-qr")
        try {
            for (role in listOf("client", "server")) {
                val text = "dppass-$role-v1:$payload"
                val path = dir.resolve("$role.png")
                assertTrue(RelayBundleQr.write(text, path))
                val before = Files.readAllBytes(path)
                assertFalse(RelayBundleQr.write(text, path))
                assertTrue(before.contentEquals(Files.readAllBytes(path)))
                val image = ImageIO.read(path.toFile())
                val size = RelayBundleQr.SIZE
                val pixels = image.getRGB(0, 0, size, size, null, 0, size)
                val decoded = QRCodeReader().decode(BinaryBitmap(HybridBinarizer(RGBLuminanceSource(size, size, pixels)))).text
                assertEquals(text, decoded)
            }
            assertNull(RelayBundleQr.image("https://example.test"))
            assertNull(RelayBundleQr.image("x".repeat(PersonalVpnBundleText.MAX_QR_TEXT + 1)))
            assertFalse(RelayBundleQr.write("not a bundle", dir.resolve("invalid.png")))
            assertFalse(Files.exists(dir.resolve("invalid.png")))
        } finally { dir.toFile().deleteRecursively() }
    }
}

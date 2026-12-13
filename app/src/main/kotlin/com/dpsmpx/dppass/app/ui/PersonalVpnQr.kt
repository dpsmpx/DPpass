package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.content.Context
import android.graphics.Bitmap
import android.widget.ImageView
import android.widget.Toast
import com.dpsmpx.dppass.R
import com.google.zxing.BarcodeFormat
import com.google.zxing.EncodeHintType
import com.google.zxing.qrcode.QRCodeWriter

/** Fixed-size QR, never a saved image or share intent. */
internal object PersonalVpnQr {
    const val SIZE = 512

    fun pixels(text: String): IntArray {
        require(text.length in 1..2048)
        val matrix = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, SIZE, SIZE, mapOf(EncodeHintType.MARGIN to 4))
        val pixels = IntArray(SIZE * SIZE)
        for (y in 0 until SIZE) {
            val row = y * SIZE
            for (x in 0 until SIZE) pixels[row + x] = if (matrix[x, y]) 0xff000000.toInt() else 0xffffffff.toInt()
        }
        return pixels
    }

    /** Payload is only copied on explicit action, with sensitive clipboard flag.
     * Caller dismisses this dialog on leaving the screen. */
    fun show(context: Context, title: Int, note: Int, payload: String): AlertDialog {
        val bitmap = Bitmap.createBitmap(pixels(payload), SIZE, SIZE, Bitmap.Config.ARGB_8888)
        val image = ImageView(context).apply {
            setImageBitmap(bitmap)
            adjustViewBounds = true
            contentDescription = context.getString(R.string.personal_vpn_qr)
        }
        val body = Ui.column(context, 12).apply {
            addView(Ui.text(context, R.style.Text_DPpass_Secondary, context.getString(note)), Ui.matchWidth())
            addView(image, Ui.matchWidth())
        }
        val dialog = AlertDialog.Builder(context)
            .setTitle(title)
            .setView(body)
            .setNegativeButton(android.R.string.cancel, null)
            .setPositiveButton(R.string.personal_vpn_copy) { _, _ ->
                if (!Ui.copy(context, context.getString(title), payload, sensitive = true)) {
                    Toast.makeText(context, R.string.personal_vpn_copy_failed, Toast.LENGTH_SHORT).show()
                }
            }.create()
        dialog.setOnDismissListener {
            image.setImageDrawable(null)
            bitmap.recycle()
        }
        Ui.secure(dialog)
        dialog.show()
        Ui.secure(dialog)
        return dialog
    }
}

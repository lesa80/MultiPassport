package local.multipassport.android

import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class InvitationImageTest {
    private fun read(vararg values: String): String? {
        val pixels = IntArray(960 * 600) { -1 }
        values.forEachIndexed { index, value ->
            val qr = QRCodeWriter().encode(value, BarcodeFormat.QR_CODE, 400, 400)
            for (y in 0 until 400) for (x in 0 until 400) {
                if (qr[x, y]) pixels[(y + 80) * 960 + x + 40 + 480 * index] = 0xff000000.toInt()
            }
        }
        return invitationFromPixels(960, 600, pixels)
    }

    @Test
    fun invitationInScreenshot() {
        val value = "MP2." + "A".repeat(150)
        assertEquals(value, read(value))
        assertEquals(value, read(value, value))
    }

    @Test
    fun rejectsUnrelatedOrAmbiguousImages() {
        assertNull(read())
        assertNull(read("https://example.org"))
        assertNull(read("MP2." + "X".repeat(509)))
        assertNull(read("MP2.first", "MP2.second"))
    }
}

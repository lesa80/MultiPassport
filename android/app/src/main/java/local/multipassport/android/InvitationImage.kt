package local.multipassport.android

import android.content.ContentResolver
import android.graphics.ImageDecoder
import android.net.Uri
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.ReaderException
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.multi.qrcode.QRCodeMultiReader

internal fun readInvitationImage(resolver: ContentResolver, uri: Uri): String? {
    require(uri.scheme == ContentResolver.SCHEME_CONTENT)
    val source = ImageDecoder.createSource(resolver, uri)
    val bitmap =
        ImageDecoder.decodeBitmap(source) { decoder, info, _ ->
            decoder.allocator = ImageDecoder.ALLOCATOR_SOFTWARE
            val (w, h) = info.size.run { width to height }
            val longest = maxOf(w, h)
            if (longest > 2560) {
                val scale = 2560.0 / longest
                decoder.setTargetSize(maxOf(1, (w * scale).toInt()), maxOf(1, (h * scale).toInt()))
            }
        }
    val width = bitmap.width
    val height = bitmap.height
    val pixels =
        try {
            IntArray(width * height).also { bitmap.getPixels(it, 0, width, 0, 0, width, height) }
        } finally {
            bitmap.recycle()
        }
    return invitationFromPixels(width, height, pixels)
}

internal fun invitationFromPixels(width: Int, height: Int, pixels: IntArray): String? {
    val source = RGBLuminanceSource(width, height, pixels)
    val hints = mapOf(DecodeHintType.TRY_HARDER to true)
    val reader = QRCodeMultiReader()
    val results =
        try {
            reader.decodeMultiple(BinaryBitmap(HybridBinarizer(source)), hints)
        } catch (_: ReaderException) {
            return null
        }
    return results
        .map { it.text.trim() }
        .filter { it.startsWith("MP2.") && it.length <= 512 }
        .distinct()
        .singleOrNull()
}

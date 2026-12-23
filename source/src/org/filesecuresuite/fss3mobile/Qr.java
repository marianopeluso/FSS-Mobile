package org.filesecuresuite.fss3mobile;

import android.graphics.Bitmap;

import com.google.zxing.BarcodeFormat;
import com.google.zxing.EncodeHintType;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.qrcode.QRCodeWriter;
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel;

import java.util.EnumMap;
import java.util.Map;

/** QR generation only (ZXing core 3.5.3, Apache-2.0). Used for the Lightning donation address. */
final class Qr {
    private Qr() { }

    static Bitmap encode(String text, int targetPx) throws Exception {
        Map<EncodeHintType, Object> h = new EnumMap<>(EncodeHintType.class);
        h.put(EncodeHintType.ERROR_CORRECTION, ErrorCorrectionLevel.L);
        h.put(EncodeHintType.MARGIN, 4);
        h.put(EncodeHintType.CHARACTER_SET, "UTF-8");
        BitMatrix m = new QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 0, 0, h);
        int n = m.getWidth();
        int scale = Math.max(1, targetPx / n);
        int size = n * scale;
        int[] px = new int[size * size];
        for (int y = 0; y < size; y++) {
            int my = y / scale;
            for (int x = 0; x < size; x++) {
                px[y * size + x] = m.get(x / scale, my) ? 0xFF000000 : 0xFFFFFFFF;
            }
        }
        Bitmap b = Bitmap.createBitmap(size, size, Bitmap.Config.ARGB_8888);
        b.setPixels(px, 0, size, 0, 0, size, size);
        return b;
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Sound of the guest, which may be louder than full scale, as 16-bit samples. The guest leaves
 * that to the headset, and its spatial audio adds up to 6 dB of bass. Cutting such peaks off is
 * heard, so the volume falls just before them and then slowly returns. This takes one frame.
 */
final class BluetoothPeaks {
    private static final int SAMPLES = 256; // one stereo SBC frame
    private static final float FULL = 32767, RISE = 1.0025f; // 6 dB in 0.7 s
    private final float[] held = new float[SAMPLES];
    private float gain = 1, most = 1; // now, and for the frame held

    // Whole frames only.
    void play(float[] in, short[] out, int count) {
        for (int at = 0; at < count; at += SAMPLES) {
            float peak = FULL;
            for (int i = 0; i < SAMPLES; ++i) peak = Math.max(peak, Math.abs(in[at + i]));
            float next = FULL / peak;
            float end = Math.min(Math.min(most, next), gain * RISE);
            for (int i = 0; i < SAMPLES; ++i) {
                float g = gain + (end - gain) * (i / 2) / (SAMPLES / 2);
                out[at + i] = (short) Math.round(held[i] * g);
            }
            System.arraycopy(in, at, held, 0, SAMPLES);
            gain = end;
            most = next;
        }
    }
}

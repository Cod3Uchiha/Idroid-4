// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.media.MediaCodec;
import android.media.MediaFormat;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Android's own decoder for the guest's AAC. It turns sound louder than full scale down
 * smoothly by itself. One thread uses this.
 */
final class BluetoothAac {
    // In every phone since Android 10. A phone's own decoder may cut loud sound off instead.
    private static final String NAME = "c2.android.aac.decoder";
    private static final long WAIT_US = 10_000;
    final int rate;
    private final MediaCodec codec;
    private final MediaCodec.BufferInfo info = new MediaCodec.BufferInfo();
    private long time;

    BluetoothAac(int rate) throws IOException {
        this.rate = rate;
        codec = MediaCodec.createByCodecName(NAME);
        try {
            MediaFormat format = MediaFormat.createAudioFormat(MediaFormat.MIMETYPE_AUDIO_AAC, rate, 2);
            format.setByteBuffer("csd-0", ByteBuffer.wrap(BluetoothLatm.config(rate)));
            codec.configure(format, null, null, 0);
            codec.start();
        } catch (RuntimeException e) {
            codec.release();
            throw new IOException(e);
        }
    }

    static boolean available() {
        try {
            MediaCodec.createByCodecName(NAME).release();
            return true;
        } catch (IOException | RuntimeException e) {
            return false;
        }
    }

    /** Takes one frame and returns how many samples of earlier ones are ready in out. */
    int decode(byte[] frame, short[] out) throws IOException {
        try {
            int count = 0, in = codec.dequeueInputBuffer(WAIT_US);
            if (in < 0) throw new IOException("AAC decoder stalled");
            ByteBuffer buffer = codec.getInputBuffer(in);
            if (buffer == null || buffer.capacity() < frame.length) throw new IOException();
            buffer.clear();
            buffer.put(frame);
            codec.queueInputBuffer(in, 0, frame.length, time, 0);
            time += 1_000_000 * 1024L / rate;
            for (int i; (i = codec.dequeueOutputBuffer(info, count == 0 ? WAIT_US : 0)) != MediaCodec.INFO_TRY_AGAIN_LATER; ) {
                if (i < 0) continue; // a format change
                ByteBuffer pcm = codec.getOutputBuffer(i);
                if (pcm == null || count + info.size / 2 > out.length) throw new IOException();
                pcm.position(info.offset);
                pcm.order(ByteOrder.nativeOrder()).asShortBuffer().get(out, count, info.size / 2);
                count += info.size / 2;
                codec.releaseOutputBuffer(i, false);
            }
            return count;
        } catch (IllegalStateException e) {
            throw new IOException(e);
        }
    }

    /** Forgets what it still holds, before sound that does not follow it. */
    void flush() throws IOException {
        try {
            codec.flush();
        } catch (IllegalStateException e) {
            throw new IOException(e);
        }
    }

    void close() { codec.release(); }
}

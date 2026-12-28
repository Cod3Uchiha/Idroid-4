// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.IOException;

/**
 * The AAC frames in the guest's audio packets. Each packet holds one AudioMuxElement
 * with its configuration (ISO/IEC 14496-3, 1.7.3), as A2DP §4.5.4 and RFC 3016 ask for.
 * Takes one stereo AAC LC program, which is all this end offers.
 */
final class BluetoothLatm {
    private static final int[] RATES = {96000, 88200, 64000, 48000, 44100, 32000, 24000, 22050, 16000, 12000, 11025, 8000};

    interface Frames { void frame(byte[] data) throws IOException; }

    private final int rate;
    private byte[] data;
    private int at; // in bits
    private boolean configured;
    private int frames;
    private int other; // bits after the frames that are not audio

    BluetoothLatm(int rate) { this.rate = rate; }

    /** The configuration a decoder needs before the first frame (AudioSpecificConfig). */
    static byte[] config(int rate) {
        int index = 0;
        while (RATES[index] != rate) ++index;
        return new byte[]{(byte) (2 << 3 | index >> 1), (byte) (index << 7 | 2 << 3)};
    }

    void read(byte[] packet, int start, Frames out) throws IOException {
        data = packet;
        at = start * 8;
        if (bits(1) == 0) configure(); // else the same as before
        else require(configured);
        for (int i = 0; i < frames; ++i) {
            int length = 0, more;
            do length += more = bits(8); while (more == 255);
            require(length > 0 && length <= (data.length * 8 - at) / 8);
            byte[] frame = new byte[length];
            for (int j = 0; j < length; ++j) frame[j] = (byte) bits(8);
            out.frame(frame);
        }
        skip(other);
    }

    private void configure() throws IOException {
        configured = false;
        int version = bits(1);
        if (version == 1) {
            require(bits(1) == 0); // a later syntax
            value(); // buffer fullness
        }
        require(bits(1) == 1); // all frames cover the same time
        frames = bits(6) + 1;
        require(bits(4) == 0 && bits(3) == 0); // one program, one layer
        int length = version == 1 ? value() : 0, start = at;
        require(bits(5) == 2); // AAC LC
        int index = bits(4);
        require(index < RATES.length && RATES[index] == rate && bits(4) == 2 && bits(3) == 0);
        if (version == 1) {
            require(at - start <= length);
            skip(length - (at - start));
        }
        require(bits(3) == 0); // each frame tells its length
        skip(8); // buffer fullness
        other = 0;
        if (bits(1) == 1) {
            if (version == 1) other = value();
            else {
                int more;
                do {
                    more = bits(1);
                    require(other < 1 << 16);
                    other = other << 8 | bits(8);
                } while (more == 1);
            }
            require(other >= 0);
        }
        if (bits(1) == 1) skip(8); // checksum
        configured = true;
    }

    private int value() throws IOException {
        int result = 0;
        for (int bytes = bits(2); bytes >= 0; --bytes) result = result << 8 | bits(8);
        return result;
    }

    private void skip(int count) throws IOException {
        require(count >= 0 && count <= data.length * 8 - at);
        at += count;
    }

    private int bits(int count) throws IOException {
        require(count <= data.length * 8 - at);
        int result = 0;
        for (; count > 0; --count, ++at) result = result << 1 | data[at >> 3] >> (7 - (at & 7)) & 1;
        return result;
    }

    private static void require(boolean ok) throws IOException {
        if (!ok) throw new IOException("Unsupported AAC packet");
    }
}

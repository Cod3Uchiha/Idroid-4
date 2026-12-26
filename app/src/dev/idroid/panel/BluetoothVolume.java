// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.Arrays;

/**
 * The volume control of a guest-facing headset: the target end of AVRCP 1.4
 * absolute volume (6.13), in single AVCTP packets (AVCTP 1.3, 6.1). Without
 * it iOS scales the samples itself and Android scales them again.
 */
final class BluetoothVolume {
    static final int PSM = 0x17;

    /** The level that is heard, 0..1. */
    interface Level {
        float get();
        /** Returns what the level is now, or the argument if that is the nearest step. */
        float set(float level);
    }

    private static final int PROFILE = 0x110e, VOLUME_CHANGED = 13;
    private static final int CONTROL = 0, STATUS = 1, NOTIFY = 3;
    private static final int NOT_IMPLEMENTED = 8, ACCEPTED = 9, REJECTED = 10, STABLE = 12, CHANGED = 13, INTERIM = 15;
    private static final byte[] SIG = {0, 0x19, 0x58}; // the Bluetooth SIG's company ID

    // One press of an iPhone's volume key is a 16th. One more for rounding.
    private static final int PRESS = 127 / 16 + 2;
    // Looks at the level, four a second, until iOS has its sound on this end.
    private static final int SETTLE = 8;

    private final Level level;
    private int listener = -1; // transaction label of the guest's pending notification
    private float heard;       // the level behind the last answer
    private boolean used;
    // iOS does not take over the level it reads at first. It keeps its own, or
    // sets the one it remembers, and either can be far too loud. Until it is
    // seen to follow this end, it is told the level again and can only lower it.
    private boolean agreed;
    private int tell = -1; // looks left until then, or -1

    BluetoothVolume(Level level) { this.level = level; }

    /** True once the guest leaves the volume to this end. */
    boolean used() { return used; }

    void closed() {
        listener = -1;
        used = false;
        agreed = false;
        tell = -1;
    }

    private static int step(float level) { return Math.round(Math.max(0, Math.min(1, level)) * 127); }

    /** The answer to a packet of the guest's, or null if it takes none. */
    byte[] receive(byte[] p) {
        // Commands only, and no fragments: none of the commands here needs them.
        if (p.length < 3 || (p[0] & 0x0e) != 0) return null;
        if (((p[1] & 255) << 8 | p[2] & 255) != PROFILE) // no such profile here
            return new byte[]{(byte) (p[0] & 0xf0 | 3), p[1], p[2]};
        if (p.length < 6) return null;
        int type = p[3] & 15, opcode = p[5] & 255;
        if (opcode == 0x30 && type == STATUS) // Unit Info: a panel
            return answer(p, STABLE, 0xff, opcode, 7, 0x48, SIG[0], SIG[1], SIG[2]);
        if (opcode == 0x31 && type == STATUS) // Subunit Info: just that one
            return answer(p, STABLE, 0xff, opcode, 7, 0x48, 0xff, 0xff, 0xff);
        if (opcode != 0 || p.length < 13 || !Arrays.equals(Arrays.copyOfRange(p, 6, 9), SIG)) {
            byte[] refused = p.clone();
            refused[0] |= 2;
            refused[3] = NOT_IMPLEMENTED;
            return refused;
        }
        int pdu = p[9] & 255, size = (p[11] & 255) << 8 | p[12] & 255;
        if (p[10] != 0 || size != p.length - 13) return pdu(p, REJECTED, pdu, 1);
        int first = size == 0 ? -1 : p[13] & 255;
        if (pdu == 0x10 && type == STATUS && size == 1) { // Get Capabilities
            if (first == 2) return pdu(p, STABLE, pdu, 2, 1, SIG[0], SIG[1], SIG[2]);
            if (first == 3) return pdu(p, STABLE, pdu, 3, 1, VOLUME_CHANGED);
        } else if (pdu == 0x31 && type == NOTIFY && size == 5) { // Register Notification
            if (first == VOLUME_CHANGED) {
                if (!used) tell = SETTLE;
                listener = p[0] & 0xf0;
                used = true;
                heard = level.get();
                return pdu(p, INTERIM, pdu, VOLUME_CHANGED, step(heard));
            }
        } else if (pdu == 0x50 && type == CONTROL && size == 1) { // Set Absolute Volume
            int wanted = first & 127;
            used = true;
            heard = level.get();
            if (!agreed && wanted > step(heard) + PRESS) {
                tell = 0;
                return pdu(p, ACCEPTED, pdu, step(heard));
            }
            agreed = true;
            int set = step(level.set(wanted / 127f));
            heard = level.get();
            return pdu(p, ACCEPTED, pdu, set);
        } else return pdu(p, REJECTED, pdu, 0); // invalid command
        return pdu(p, REJECTED, pdu, 1); // invalid parameter
    }

    /**
     * Tells the guest, once per registration, that the level changed since the
     * last answer, or that it still has to follow it. Or null.
     */
    byte[] changed() {
        if (tell > 0) --tell;
        if (listener < 0) return null;
        float now = level.get();
        if (now == heard && tell != 0) return null;
        if (tell == 0) tell = -1;
        heard = now;
        byte[] p = {(byte) listener, PROFILE >> 8, PROFILE & 255};
        listener = -1;
        return pdu(p, CHANGED, 0x31, VOLUME_CHANGED, step(now));
    }

    private static byte[] pdu(byte[] p, int code, int pdu, int... values) {
        int[] body = new int[7 + values.length];
        for (int i = 0; i < 3; ++i) body[i] = SIG[i];
        body[3] = pdu;
        body[6] = values.length;
        System.arraycopy(values, 0, body, 7, values.length);
        return answer(p, code, 0x48, 0, body);
    }

    private static byte[] answer(byte[] p, int code, int subunit, int opcode, int... body) {
        byte[] r = new byte[6 + body.length];
        r[0] = (byte) (p[0] & 0xf0 | 2);
        r[1] = p[1];
        r[2] = p[2];
        r[3] = (byte) code;
        r[4] = (byte) subunit;
        r[5] = (byte) opcode;
        for (int i = 0; i < body.length; ++i) r[6 + i] = (byte) body[i];
        return r;
    }
}

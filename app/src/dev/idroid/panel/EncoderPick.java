// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.List;

/**
 * Which of a device's video encoders a stream gets, and why the others were passed over. Kept
 * free of the Android framework so a host test can check the choice: the caller fills one
 * Candidate per encoder from MediaCodecInfo.
 */
final class EncoderPick {
    /** What the caller knows about one encoder, in the order MediaCodecList gave it. */
    static final class Candidate {
        final String name;
        final boolean encoder;
        final boolean alias;
        final boolean hardwareAccelerated;
        final boolean softwareOnly;
        final boolean supportsMime;
        final boolean supportsColor;
        final boolean supportsFormat;
        final int minBits;
        final int maxBits;

        Candidate(String name, boolean encoder, boolean alias, boolean hardwareAccelerated,
                  boolean softwareOnly, boolean supportsMime, boolean supportsColor,
                  boolean supportsFormat, int minBits, int maxBits) {
            this.name = name;
            this.encoder = encoder;
            this.alias = alias;
            this.hardwareAccelerated = hardwareAccelerated;
            this.softwareOnly = softwareOnly;
            this.supportsMime = supportsMime;
            this.supportsColor = supportsColor;
            this.supportsFormat = supportsFormat;
            this.minBits = minBits;
            this.maxBits = maxBits;
        }
    }

    private EncoderPick() {}

    /**
     * Why a candidate is not taken, or null when it is. `allowSoftware` lets the camera take a
     * software encoder as its last resort: a recording encoded slowly still has its video, one
     * with no encoder at all has none.
     */
    static String refused(Candidate c, boolean allowSoftware) {
        if (!c.encoder) return "not an encoder";
        if (c.alias) return "an alias";
        if (!c.supportsMime) return "does not take this mime type";
        if (!c.supportsColor) return "does not take this colour format";
        if (!c.hardwareAccelerated || c.softwareOnly) {
            if (!allowSoftware) return "not hardware accelerated";
        }
        if (!c.supportsFormat) return "does not take this format";
        return null;
    }

    /** The index of the encoder to use, or -1 when every candidate is refused. */
    static int choose(List<Candidate> candidates, boolean allowSoftware) {
        for (int i = 0; i < candidates.size(); ++i) {
            if (refused(candidates.get(i), allowSoftware) == null) return i;
        }
        return -1;
    }
}

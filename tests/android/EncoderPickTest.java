// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of EncoderPick: which encoder a camera recording gets, and why the others are
// passed over. The case that matters is the one in #5125, a phone whose hardware AVC encoder
// refuses the format the camera asks for while a software encoder takes it: the recording then
// has an audio track and no video track, and nothing in the log says so.
package dev.idroid.panel;

import java.util.ArrayList;
import java.util.List;

public final class EncoderPickTest {
    private static int failures;

    private static EncoderPick.Candidate cand(String name, boolean hardware, boolean software,
                                              boolean color, boolean format, int min, int max) {
        return new EncoderPick.Candidate(name, true, false, hardware, software, true, color, format, min, max);
    }

    private static void expect(String what, int got, int want) {
        if (got == want) return;
        System.err.println("FAIL: " + what + ": chose " + got + ", want " + want);
        ++failures;
    }

    public static void main(String[] args) {
        // A hardware encoder that takes the format is taken, as before.
        List<EncoderPick.Candidate> hw = new ArrayList<>();
        hw.add(cand("c2.qti.avc.encoder", true, false, true, true, 0, 0));
        expect("hardware that takes the format", EncoderPick.choose(hw, false), 0);

        // #5125: the hardware encoder refuses the format, a software encoder takes it.
        List<EncoderPick.Candidate> mixed = new ArrayList<>();
        mixed.add(cand("c2.exynos.avc.encoder", true, false, true, false, 0, 0));
        mixed.add(cand("c2.android.avc.encoder", false, true, true, true, 0, 0));
        expect("a recording keeps its video through the software encoder",
               EncoderPick.choose(mixed, true), 1);

        // The screen and CarPlay paths keep refusing a software encoder: they are real time.
        expect("a real-time stream does not fall back to software",
               EncoderPick.choose(mixed, false), -1);

        // Nothing that can encode leaves nothing to choose.
        List<EncoderPick.Candidate> none = new ArrayList<>();
        none.add(new EncoderPick.Candidate("c2.android.avc.decoder", false, false, false, true, true, true, true, 0, 0));
        expect("a decoder is not an encoder", EncoderPick.choose(none, true), -1);

        if (failures != 0) {
            System.err.println(failures + " encoder pick checks failed");
            System.exit(1);
        }
        System.out.println("encoder pick: all checks passed");
    }
}

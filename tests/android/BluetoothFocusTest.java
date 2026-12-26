// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

public final class BluetoothFocusTest implements BluetoothFocus.Host {
    private static final short[] SILENCE = {0, 3, -4, 0}, SOUND = {0, 0, -900, 0};
    private final BluetoothFocus focus = new BluetoothFocus(this);
    private int answer = BluetoothFocus.GRANTED;
    private int claim, requests, abandoned, pauses;

    @Override public int request(int claim) {
        this.claim = claim;
        ++requests;
        return answer;
    }

    @Override public void abandon() { ++abandoned; }
    @Override public void pause() { ++pauses; }

    private static void check(boolean ok) { if (!ok) throw new AssertionError(); }

    private void state(int requests, int abandoned, int pauses) {
        check(this.requests == requests && this.abandoned == abandoned && this.pauses == pauses);
    }

    private float sound(long now) { return focus.play(SOUND, SOUND.length, now); }
    private float silence(long now) { return focus.play(SILENCE, SILENCE.length, now); }

    // An open stream without a sound does not stop another app's music.
    private void silent() {
        for (int now = 0; now < 5000; now += 20) silence(now);
        state(0, 0, 0);
        check(focus.play(SOUND, 2, 5000) == 0 && requests == 0); // only what is played counts
        check(sound(5020) == 1);
        check(silence(5040) == 1 && silence(6019) == 1);
        state(1, 0, 0);
        silence(6020);
        state(1, 1, 0);
        check(sound(6040) == 1);
        focus.release();
        focus.release();
        state(2, 2, 0);
    }

    // Another app plays: pause the guest once, and stay silent until it did.
    private void taken() {
        check(sound(0) == 1);
        focus.changed(claim, BluetoothFocus.LOSS);
        state(1, 1, 1);
        int old = claim;
        for (int now = 20; now < 3000; now += 20) check(sound(now) == 0);
        focus.changed(old, BluetoothFocus.GAIN);
        focus.changed(old, BluetoothFocus.LOSS);
        check(sound(3000) == 0);
        silence(3980);
        check(sound(3990) == 0); // too short to be a pause
        silence(4990);
        state(1, 1, 1);
        check(sound(5010) == 1);
        focus.changed(old, BluetoothFocus.LOSS); // an earlier claim's
        check(sound(5030) == 1);
        state(2, 1, 1);
        // The end of the stream is a pause as well.
        focus.changed(claim, BluetoothFocus.LOSS);
        focus.release();
        check(sound(5050) == 1);
        state(3, 2, 2);
    }

    private void interrupted() {
        check(sound(0) == 1);
        focus.changed(claim, BluetoothFocus.DUCK);
        check(sound(20) == 0.25f);
        focus.changed(claim, BluetoothFocus.LOSS_TRANSIENT);
        check(sound(40) == 0);
        focus.changed(claim, BluetoothFocus.GAIN);
        check(sound(60) == 1);
        state(1, 0, 0);
    }

    private void refused() {
        answer = 0;
        check(sound(0) == 0 && sound(980) == 0);
        state(1, 1, 0);
        answer = 2; // delayed
        check(sound(1000) == 0 && sound(5000) == 0);
        state(2, 1, 0);
        focus.changed(claim, BluetoothFocus.DUCK);
        check(sound(5020) == 0); // never had it
        focus.changed(claim, BluetoothFocus.GAIN);
        check(sound(5040) == 1);
        state(2, 1, 0);
    }

    public static void main(String[] args) {
        new BluetoothFocusTest().silent();
        new BluetoothFocusTest().taken();
        new BluetoothFocusTest().interrupted();
        new BluetoothFocusTest().refused();
        System.out.println("BluetoothFocusTest: ok");
    }
}

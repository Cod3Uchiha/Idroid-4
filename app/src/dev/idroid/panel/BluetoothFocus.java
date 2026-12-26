// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

/**
 * Android's audio focus for what the guest plays through its headset. Another
 * app that starts to play takes it for good, and the guest is then told to
 * pause. A guest can keep its stream open without a sound, so only an audible
 * one asks for the focus, and a silence gives it back.
 */
final class BluetoothFocus {
    // AudioManager's results and changes.
    static final int GRANTED = 1, GAIN = 1, LOSS = -1, LOSS_TRANSIENT = -2, DUCK = -3;
    static final int QUIET_MS = 1000, RETRY_MS = 1000;
    private static final int AUDIBLE = 4;
    private static final float DUCKED = 0.25f;

    interface Host {
        /** Ask Android. Later changes go to changed with this claim. */
        int request(int claim);
        void abandon();
        /** Tell the guest that it is not heard any more. */
        void pause();
    }

    private final Host host;
    private int claim; // counts up, so that a change for an earlier one is ignored
    private boolean held; // asked for, granted or not yet
    private boolean owned; // granted at least once
    private boolean lost; // for good, until the guest falls silent
    private float gain;
    private long heardAt, retryAt;

    BluetoothFocus(Host host) { this.host = host; }

    private static boolean audible(short[] samples, int count) {
        for (int i = 0; i < count; ++i) if (samples[i] > AUDIBLE || samples[i] < -AUDIBLE) return true;
        return false;
    }

    /** The gain for these samples, 0 while something else is to be heard. */
    synchronized float play(short[] samples, int count, long now) {
        if (audible(samples, count)) {
            heardAt = now;
            if (!held && !lost && now >= retryAt) request(now);
        } else if ((held || lost) && now - heardAt >= QUIET_MS) release();
        return gain;
    }

    private void request(long now) {
        held = true;
        owned = false;
        gain = 0;
        int result = host.request(++claim);
        if (result == GRANTED) {
            owned = true;
            gain = 1;
        } else if (result == 0) { // refused, no change will follow
            drop();
            retryAt = now + RETRY_MS;
        } // else delayed, a gain follows
    }

    private void drop() {
        ++claim;
        held = false;
        gain = 0;
        host.abandon();
    }

    /** The guest stopped playing. */
    synchronized void release() {
        lost = false;
        retryAt = 0;
        if (held) drop();
    }

    synchronized void changed(int claim, int change) {
        if (!held || claim != this.claim) return;
        switch (change) {
            case GAIN:
                owned = true;
                gain = 1;
                break;
            case DUCK:
                gain = owned ? DUCKED : 0;
                break;
            case LOSS_TRANSIENT:
                gain = 0;
                break;
            case LOSS:
                lost = true;
                drop();
                host.pause();
                break;
            default:
                break;
        }
    }
}

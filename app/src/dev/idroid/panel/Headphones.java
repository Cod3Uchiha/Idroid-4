// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.media.AudioDeviceInfo;
import android.media.AudioManager;
import android.os.Build;

/**
 * Headphones on this device, which iOS is to have as headphones and not as its speaker: it then
 * leaves out the tuning for the speaker, keeps a volume for them and pauses when they go.
 *
 * A headset iOS is connected to by itself (BluetoothOutput) is not among them. What iOS plays
 * on its own speaker is then for the speaker here, though Android would send it to the headset.
 */
final class Headphones {
    /** No headphones, where a level in decibels would be. */
    static final float NONE = 1;

    private static boolean known;  // `device` is still right
    private static String linked;  // the headset iOS had by itself as of then
    private static AudioDeviceInfo device;
    private static int step = -1;  // Android's volume as iOS last had it, -1: iOS is to be told
    private static boolean told;   // iOS has been told whether there are any

    /** The outputs of this device have changed. */
    static synchronized void devicesChanged() { known = false; }

    /** The link to iOS is new, and iOS may be too. */
    static synchronized void connected() {
        step = -1;
        told = false;
    }

    static synchronized boolean present(Context context) {
        String now = BluetoothOutput.linked();
        if (!known || !java.util.Objects.equals(now, linked)) {
            int before = device == null ? -1 : device.getId();
            linked = now;
            device = find(context);
            known = true;
            if ((device == null ? -1 : device.getId()) != before) connected();
        }
        return device != null;
    }

    /** Whether what iOS plays to its headphones goes out over Bluetooth. */
    static synchronized boolean wireless(Context context) {
        return present(context) && bluetooth(device.getType());
    }

    /** Tells iOS what is new. Main thread, once a second. True if iOS is to have headphones. */
    static synchronized boolean update(Context context, VolumeLink link) {
        boolean present = present(context);
        if (link == null) return present;
        if (!present) {
            if (!told) link.headphones(NONE);
            told = true;
            return false;
        }
        if (BluetoothOutput.controlsVolume() && told) return true;  // Android's volume is that headset's
        AudioManager audio = context.getSystemService(AudioManager.class);
        int now = audio.getStreamVolume(AudioManager.STREAM_MUSIC);
        if (told && now == step) return true;
        step = now;
        told = true;
        link.headphones(decibels(audio, now));
        return true;
    }

    /** iOS set the level of its headphones. */
    static synchronized void level(Context context, float db) {
        if (!present(context) || BluetoothOutput.controlsVolume()) return;
        AudioManager audio = context.getSystemService(AudioManager.class);
        int low = 0, high = audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC);
        while (low < high) {  // the lowest step that is not quieter
            int middle = (low + high) / 2;
            if (decibels(audio, middle) < db) low = middle + 1;
            else high = middle;
        }
        if (low > 0 && db - decibels(audio, low - 1) < decibels(audio, low) - db) --low;
        step = low;
        if (audio.getStreamVolume(AudioManager.STREAM_MUSIC) != low)
            audio.setStreamVolume(AudioManager.STREAM_MUSIC, low, 0);
    }

    // Bluetooth headphones get Android's volume as it is and have a loudness of their own for
    // it, as they do with an iPhone. The volume is the same number on both sides then: the
    // decibels are those of iOS (idroid_audio.c), not Android's.
    private static float decibels(AudioManager audio, int step) {
        if (bluetooth(device.getType())) {
            float volume = step / (float) Math.max(1, audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC));
            return volume < 0.5f ? -76 + 91.2f * volume : -30.4f + 60.8f * (volume - 0.5f);
        }
        if (Build.VERSION.SDK_INT >= 28) {
            float db = audio.getStreamVolumeDb(AudioManager.STREAM_MUSIC, step, device.getType());
            return db < -200 ? -200 : Math.min(db, 0);  // no sound at all is minus infinity
        }
        return -60 + 60f * step / Math.max(1, audio.getStreamMaxVolume(AudioManager.STREAM_MUSIC));
    }

    /** The device for what iOS plays without a Bluetooth link of its own, null for Android's choice. */
    static synchronized AudioDeviceInfo output(Context context) {
        AudioDeviceInfo controller = GamepadAudio.headset(context);
        if (controller != null) return controller;
        if (present(context)) return linked == null ? null : device;
        return linked == null ? null : speaker(context);
    }

    private static AudioDeviceInfo speaker(Context context) {
        for (AudioDeviceInfo info : outputs(context))
            if (info.getType() == AudioDeviceInfo.TYPE_BUILTIN_SPEAKER) return info;
        return null;
    }

    private static AudioDeviceInfo find(Context context) {
        AudioDeviceInfo found = null;
        for (AudioDeviceInfo info : outputs(context)) {
            if (!headphones(info.getType())) continue;
            if (linked != null && Build.VERSION.SDK_INT >= 28 && linked.equalsIgnoreCase(info.getAddress())) continue;
            found = info;
        }
        return found;
    }

    private static AudioDeviceInfo[] outputs(Context context) {
        return context.getSystemService(AudioManager.class).getDevices(AudioManager.GET_DEVICES_OUTPUTS);
    }

    private static boolean bluetooth(int type) {
        return type == AudioDeviceInfo.TYPE_BLUETOOTH_A2DP || type == AudioDeviceInfo.TYPE_BLE_HEADSET
                || type == AudioDeviceInfo.TYPE_HEARING_AID;
    }

    static boolean headphones(int type) {
        switch (type) {
            case AudioDeviceInfo.TYPE_WIRED_HEADSET:
            case AudioDeviceInfo.TYPE_WIRED_HEADPHONES:
            case AudioDeviceInfo.TYPE_USB_HEADSET:
            case AudioDeviceInfo.TYPE_BLUETOOTH_A2DP:
            case AudioDeviceInfo.TYPE_HEARING_AID:
            case AudioDeviceInfo.TYPE_BLE_HEADSET:
                return true;
            default:
                return false;
        }
    }
}

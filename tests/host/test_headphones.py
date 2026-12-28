# SPDX-License-Identifier: GPL-3.0-or-later
"""Run Headphones with a small Android: which device counts, and one level on both sides."""

from pathlib import Path
import subprocess
import tempfile
import unittest


PANEL = Path(__file__).resolve().parents[2] / "app/src/dev/idroid/panel"

SOURCES = {
    "android/content/Context.java": """package android.content;
        public class Context {
            public final android.media.AudioManager audio = new android.media.AudioManager();
            @SuppressWarnings("unchecked") public <T> T getSystemService(Class<T> c) { return (T) audio; }
        }""",
    "android/os/Build.java": """package android.os;
        public class Build { public static class VERSION { public static int SDK_INT = 34; } }""",
    "android/media/AudioDeviceInfo.java": """package android.media;
        public class AudioDeviceInfo {
            public static final int TYPE_BUILTIN_SPEAKER = 2, TYPE_WIRED_HEADSET = 3, TYPE_WIRED_HEADPHONES = 4,
                    TYPE_BLUETOOTH_A2DP = 8, TYPE_USB_HEADSET = 22, TYPE_HEARING_AID = 23, TYPE_BLE_HEADSET = 26;
            private final int id, type;
            private final String address;
            public AudioDeviceInfo(int id, int type, String address) { this.id = id; this.type = type; this.address = address; }
            public int getId() { return id; }
            public int getType() { return type; }
            public String getAddress() { return address; }
        }""",
    "android/media/AudioManager.java": """package android.media;
        public class AudioManager {
            public static final int STREAM_MUSIC = 3, GET_DEVICES_OUTPUTS = 2;
            public AudioDeviceInfo[] devices = {};
            public int step, set;
            public AudioDeviceInfo[] getDevices(int flags) { return devices; }
            public int getStreamMaxVolume(int s) { return 15; }
            public int getStreamVolume(int s) { return step; }
            public void setStreamVolume(int s, int v, int flags) { step = v; ++set; }
            // Two decibels a step below the loudest, and no sound at the lowest.
            public float getStreamVolumeDb(int s, int v, int type) {
                return v == 0 ? Float.NEGATIVE_INFINITY : (v - 15) * 2;
            }
        }""",
    "dev/idroid/panel/GamepadAudio.java": """package dev.idroid.panel;
        class GamepadAudio {
            static android.media.AudioDeviceInfo device;
            static android.media.AudioDeviceInfo headset(android.content.Context c) { return device; }
        }""",
    "dev/idroid/panel/BluetoothOutput.java": """package dev.idroid.panel;
        class BluetoothOutput {
            static String linked;
            static boolean own;
            static String linked() { return linked; }
            static boolean controlsVolume() { return own; }
        }""",
    "dev/idroid/panel/VolumeLink.java": """package dev.idroid.panel;
        class VolumeLink {
            final java.util.ArrayList<Float> sent = new java.util.ArrayList<>();
            void headphones(float db) { sent.add(db); }
        }""",
    "dev/idroid/panel/Driver.java": """package dev.idroid.panel;
        import android.media.AudioDeviceInfo;
        public class Driver {
            static VolumeLink link = new VolumeLink();
            static android.content.Context app = new android.content.Context();
            static void check(boolean ok, String what) { if (!ok) throw new AssertionError(what); }
            static void sent(String what, Float... db) {
                check(link.sent.equals(java.util.Arrays.asList(db)), what + ": " + link.sent);
                link.sent.clear();
            }
            static void devices(AudioDeviceInfo... all) {
                app.audio.devices = all;
                Headphones.devicesChanged();
            }
            public static void main(String[] args) {
                AudioDeviceInfo speaker = new AudioDeviceInfo(1, 2, ""), wired = new AudioDeviceInfo(2, 4, ""),
                        pods = new AudioDeviceInfo(3, 8, "AA:BB");
                app.audio.step = 5;
                devices(speaker);
                check(!Headphones.update(app, link), "a speaker is no headphones");
                Headphones.update(app, link);
                sent("none, once", 1f);
                check(Headphones.output(app) == null, "Android picks the output");
                check(!Headphones.wireless(app), "a speaker is not wireless");

                devices(speaker, wired);
                check(Headphones.update(app, link), "wired");
                check(!Headphones.wireless(app), "a cable is not wireless");
                Headphones.update(app, link);
                sent("their level, once", -20f);
                app.audio.step = 10;
                Headphones.update(app, link);
                sent("Android's volume changed", -10f);
                Headphones.level(app, -10.9f);
                check(app.audio.step == 10 && app.audio.set == 0, "the nearest step is the one there is");
                Headphones.level(app, -5);
                check(app.audio.step == 12 || app.audio.step == 13, "iOS's level: " + app.audio.step);
                Headphones.update(app, link);
                sent("iOS's level does not come back");
                Headphones.level(app, -300);
                check(app.audio.step == 0, "silence");
                Headphones.level(app, 0);
                check(app.audio.step == 15, "the loudest");

                Headphones.connected();
                Headphones.update(app, link);
                sent("a new link", 0f);
                devices(speaker);
                check(!Headphones.update(app, link), "unplugged");
                sent("gone", 1f);
                Headphones.level(app, -20);
                check(app.audio.step == 15, "no headphones, no level");

                devices(speaker, pods);
                Headphones.update(app, link);
                sent("Bluetooth", 0f);
                check(Headphones.output(app) == null, "Android plays to them");
                check(Headphones.wireless(app), "Bluetooth is wireless");
                // The same share of the volume on both sides, whatever Android takes a step for.
                float[] share = {-76, -76 + 91.2f * 3 / 15, -30.4f + 60.8f * (9 / 15f - 0.5f), 0};
                int[] steps = {0, 3, 9, 15};
                for (int i = 0; i < 4; ++i) {
                    Headphones.level(app, share[i]);
                    check(app.audio.step == steps[i], "iOS's volume over Bluetooth: " + app.audio.step);
                }
                app.audio.step = 3;
                Headphones.update(app, link);
                check(link.sent.size() == 1 && Math.abs(link.sent.get(0) - share[1]) < 0.01f, "Android's: " + link.sent);
                link.sent.clear();
                app.audio.step = 15;
                Headphones.update(app, link);
                link.sent.clear();
                BluetoothOutput.linked = "aa:bb";
                BluetoothOutput.own = true;
                check(!Headphones.update(app, link), "iOS's own headset");
                sent("gone, iOS has it by itself", 1f);
                check(Headphones.output(app) == speaker, "the speaker's sound stays out of the headset");
                check(!Headphones.wireless(app), "the headset is iOS's own");
                devices(speaker, pods, wired);
                check(Headphones.update(app, link), "both");
                Headphones.update(app, link);
                sent("wired beside iOS's own", 0f);
                Headphones.level(app, -20);
                check(app.audio.step == 15, "the volume is the headset's");
                check(Headphones.output(app) == wired, "wired beside iOS's own");
                BluetoothOutput.linked = null;
                BluetoothOutput.own = false;
                GamepadAudio.device = wired;
                devices(speaker, wired);
                check(Headphones.output(app) == wired, "a controller's headset");
            }
        }""",
}


class HeadphonesTest(unittest.TestCase):
    def test_headphones(self):
        with tempfile.TemporaryDirectory() as tmp:
            files = [str(PANEL / "Headphones.java")]
            for name, text in SOURCES.items():
                path = Path(tmp) / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text, encoding="utf-8")
                files.append(str(path))
            subprocess.run(["javac", "--release", "8", "-Xlint:-options", "-d", tmp + "/out", *files], check=True)
            subprocess.run(["java", "-cp", tmp + "/out", "dev.idroid.panel.Driver"], check=True)


if __name__ == "__main__":
    unittest.main()

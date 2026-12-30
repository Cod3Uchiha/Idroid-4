// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.Map;
import java.util.TreeMap;

/**
 * The settings that iOS takes only as it boots, as they were at its last boot: how many differ
 * now is what the settings offer a restart for.
 */
final class BootedSettings {
    private static final String PREFS = "booted-settings";
    private static volatile RotationSnapshot activeRotationSnapshot;

    static final class RotationSnapshot {
        final String strategyName;
        final int targetDisplayId;
        final String targetConnectionToken;

        RotationSnapshot(String strategyName, int targetDisplayId, String targetConnectionToken) {
            this.strategyName = strategyName;
            this.targetDisplayId = targetDisplayId;
            this.targetConnectionToken = targetConnectionToken == null ? "" : targetConnectionToken;
        }
    }

    private BootedSettings() { }

    /** What of the display page's choices a boot reads, each under a name of this class's own. */
    private static Map<String, String> now(Context c) {
        Map<String, String> now = new TreeMap<>();
        SharedPreferences panel = c.getSharedPreferences("panel", Context.MODE_PRIVATE);
        Device device = Device.current(c);
        if (device == Device.PHONE) {
            SharedPreferences display = c.getSharedPreferences(PhoneDisplay.PREFS, Context.MODE_PRIVATE);
            now.put("width", "" + display.getInt(PhoneDisplay.WIDTH, PhoneDisplay.DEFAULT_WIDTH));
            now.put("scale", "" + display.getInt(PhoneDisplay.SCALE, PhoneDisplay.DEFAULT_SCALE));
            now.put("immersive", "" + display.getBoolean(PhoneDisplay.IMMERSIVE, false));
            now.put("island", panel.getString(Kernel.DYNAMIC_ISLAND, "off"));
            now.put("lock", "" + panel.getBoolean(LockScreen.LOCK_PREF, false));
        } else if (device == Device.MAC) {
            now.put("orientation", Device.MacOrientation.current(c).name());
            now.put("resolution", Device.MacResolutionCap.current(c).name());
            MacDesktopPrefs.RotationStrategy strategy = MacDesktopPrefs.RotationStrategy.current(c);
            now.put("rotationStrategy", strategy.name());
            now.put("rotationTargetConnectionToken", MacDesktop.rotationTargetConnectionToken(
                    strategy.name(), MacDesktopPrefs.targetDisplayConnectionToken(c)));
        }
        now.put("refresh", Gpu.RefreshMode.current(c).name());
        now.put("driver", Gpu.DriverMode.current(c).name());
        now.put("turnip", Gpu.TurnipMode.current(c).name());
        now.put("cpu", "" + Gpu.cpuChosen(c));
        return now;
    }

    private static String key(Context c, String name) {
        return Device.current(c).model + "/" + name;
    }

    static String last(Context c, String name) {
        return c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getString(key(c, name), null);
    }

    static RotationSnapshot activeRotationSnapshot(Context c) {
        RotationSnapshot snapshot = activeRotationSnapshot;
        if (snapshot != null) return snapshot;
        SharedPreferences booted = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String sessionKey = key(c, "activeRotationSession");
        if (!booted.contains(sessionKey) || !booted.getBoolean(sessionKey, false)) return null;
        if (booted.getString(key(c, "rotationStrategy"), null) == null) return null;
        restoreActiveRotationSnapshot(c);
        return activeRotationSnapshot;
    }

    static void restoreActiveRotationSnapshot(Context c) {
        SharedPreferences booted = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String sessionKey = key(c, "activeRotationSession");
        if (booted.contains(sessionKey) && !booted.getBoolean(sessionKey, false)) {
            activeRotationSnapshot = null;
            return;
        }
        String strategy = booted.getString(key(c, "rotationStrategy"), null);
        if (strategy == null) {
            activeRotationSnapshot = null;
            return;
        }
        String savedId = booted.getString(key(c, "activeRotationTargetId"), null);
        if (savedId == null) savedId = booted.getString(key(c, "rotationTarget"), null);
        int displayId = -1;
        try {
            if (savedId != null) displayId = Integer.parseInt(savedId);
        } catch (NumberFormatException ignored) {
        }
        String token = booted.getString(key(c, "activeRotationTargetConnectionToken"), null);
        RotationSnapshot restored = new RotationSnapshot(strategy, displayId, token);
        if (!booted.contains(sessionKey) || booted.getBoolean(sessionKey, false))
            activeRotationSnapshot = restored;
    }

    static void clearActiveRotationSnapshot(Context c) {
        c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putBoolean(key(c, "activeRotationSession"), false).apply();
        activeRotationSnapshot = null;
    }

    /** Called as a boot begins, before it reads any of them. */
    static void remember(Context c) {
        SharedPreferences.Editor e = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit();
        Map<String, String> settings = now(c);
        settings.forEach((name, value) -> e.putString(key(c, name), value));
        if (Device.current(c) == Device.MAC) {
            e.putBoolean(key(c, "activeRotationSession"), true);
            String token = MacDesktop.rotationTargetConnectionToken(settings.get("rotationStrategy"),
                    MacDesktopPrefs.targetDisplayConnectionToken(c));
            int displayId = MacDesktop.hasDisplayIdentity(token) ? MacDesktopPrefs.targetDisplayId(c) : -1;
            e.putString(key(c, "activeRotationTargetId"), "" + displayId);
            e.putString(key(c, "activeRotationTargetConnectionToken"), token == null ? "" : token);
            activeRotationSnapshot = new RotationSnapshot(settings.get("rotationStrategy"), displayId, token);
        } else {
            e.putBoolean(key(c, "activeRotationSession"), false);
            activeRotationSnapshot = null;
        }
        e.apply();
    }

    /**
     * How many wait for the next boot; 0 where nothing runs. A setting without a record, which a
     * boot by an earlier version leaves, does not count. Not for the main thread: it asks the
     * system whether it runs.
     */
    static int waiting(Context c) {
        if (!Kernel.running(c)) return 0;
        SharedPreferences booted = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        int waiting = 0;
        for (Map.Entry<String, String> setting : now(c).entrySet()) {
            String then = booted.getString(key(c, setting.getKey()), null);
            if (then != null && !then.equals(setting.getValue())) ++waiting;
        }
        return waiting;
    }
}

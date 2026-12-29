// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.system.ErrnoException;
import android.system.Os;

import java.io.File;

/**
 * Optional read-only view of Android's media folders inside iOS Photos as DCIM/101APPLE..108APPLE.
 *
 * Off by default. Turning it on in Settings requests Android's media read permission and passes
 * --host-dcim to ikernel on the next iOS start. Files are never copied or modified from iOS.
 */
final class HostPhotos {
    static final int REQUEST = 43;  // Activity.requestPermissions' code
    private static final String KEY = "host-photos";  // the "panel" preferences' key

    static final String[][] MOUNTS = {
        {"101APPLE", "/storage/emulated/0/DCIM/Camera"},
        {"102APPLE", "/storage/emulated/0/DCIM/Screenshots"},
        {"103APPLE", "/storage/emulated/0/DCIM/ScreenRecorder"},
        {"104APPLE", "/storage/emulated/0/DCIM/Snapchat"},
        {"105APPLE", "/storage/emulated/0/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Images"},
        {"106APPLE", "/storage/emulated/0/Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Video"},
        {"107APPLE", "/storage/emulated/0/Pictures"},
        {"108APPLE", "/storage/emulated/0/Movies"},
    };

    private HostPhotos() { }

    static boolean supported(Context c) {
        return Device.current(c).ios();
    }

    static boolean optedIn(Context c) {
        return supported(c) && c.getSharedPreferences("panel", Context.MODE_PRIVATE).getBoolean(KEY, false);
    }

    static boolean granted(Context c) {
        if (Build.VERSION.SDK_INT >= 33) {
            return c.checkSelfPermission(Manifest.permission.READ_MEDIA_IMAGES) == PackageManager.PERMISSION_GRANTED
                    && c.checkSelfPermission(Manifest.permission.READ_MEDIA_VIDEO) == PackageManager.PERMISSION_GRANTED;
        }
        return c.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    static boolean active(Context c) {
        return optedIn(c) && granted(c);
    }

    static String[] permissions() {
        if (Build.VERSION.SDK_INT >= 33) {
            return new String[] {
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VIDEO,
                Manifest.permission.ACCESS_MEDIA_LOCATION,
            };
        }
        if (Build.VERSION.SDK_INT >= 29) {
            return new String[] {
                Manifest.permission.READ_EXTERNAL_STORAGE,
                Manifest.permission.ACCESS_MEDIA_LOCATION,
            };
        }
        return new String[] {Manifest.permission.READ_EXTERNAL_STORAGE};
    }

    /** Changes the setting; to turn it on, the media permission is asked for first if missing. */
    static void toggle(Activity a, boolean on) {
        if (on && !granted(a)) {
            a.requestPermissions(permissions(), REQUEST);
            return;
        }
        a.getSharedPreferences("panel", Context.MODE_PRIVATE).edit().putBoolean(KEY, on).apply();
    }

    /**
     * Creates empty DCIM/101APPLE..108APPLE mount points for readable host folders when enabled,
     * and cleans up empty mount points when disabled (never removing non-empty directories).
     */
    static void prepareStubs(Context c, File root) {
        File dcim = new File(root, "private/var/mobile/Media/DCIM");
        boolean on = active(c);
        for (String[] m : MOUNTS) {
            File stub = new File(dcim, m[0]);
            if (on) {
                File host = new File(m[1]);
                if (!host.isDirectory() || !host.canRead()) continue;
                if (!stub.isDirectory()) stub.mkdirs();
                try { Os.chmod(stub.getPath(), 0755); } catch (ErrnoException ignored) { }
            } else if (stub.isDirectory()) {
                String[] entries = stub.list();
                if (entries != null && entries.length == 0) stub.delete();
            }
        }
    }
}

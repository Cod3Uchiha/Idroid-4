// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Environment;
import android.system.ErrnoException;
import android.system.Os;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Optional read-only view of Android's media folders inside iOS Photos.
 *
 * Off by default and stored per guest device. Turning it on requests Android's full media read
 * permission (rejecting Android 14+ temporary selected-photo grants), resolves the current user's
 * primary shared storage dynamically, allocates non-colliding DCIM/500APPLE+ slots (never
 * shadowing existing files or guest photos), tracks owned stubs atomically, and passes repeatable
 * --host-dcim SLOT=HOST_PATH flags to ikernel.
 *
 * When disabled and no marker file exists, DCIM/ is never touched.
 */
final class HostPhotos {
    static final int REQUEST = 43;  // Activity.requestPermissions' code
    private static final String KEY_PREFIX = "host-photos_";  // per-device "panel" preference
    private static final String STUBS_MARKER = "host-photos-stubs.txt";

    private static final String[] RELATIVE_FOLDERS = {
        "DCIM/Camera",
        "DCIM/Screenshots",
        "DCIM/ScreenRecorder",
        "DCIM/Snapchat",
        "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Images",
        "Android/media/com.whatsapp/WhatsApp/Media/WhatsApp Video",
        "Pictures",
        "Movies",
    };

    private HostPhotos() { }

    static boolean supported(Context c) {
        return Device.current(c).ios();
    }

    private static String prefKey(Device device) {
        return KEY_PREFIX + device.model;
    }

    static boolean optedIn(Context c) {
        return optedIn(c, Device.current(c));
    }

    static boolean optedIn(Context c, Device device) {
        return device.ios()
                && c.getSharedPreferences("panel", Context.MODE_PRIVATE).getBoolean(prefKey(device), false);
    }

    static boolean granted(Context c) {
        if (Build.VERSION.SDK_INT >= 33) {
            return c.checkSelfPermission(Manifest.permission.READ_MEDIA_IMAGES) == PackageManager.PERMISSION_GRANTED
                    && c.checkSelfPermission(Manifest.permission.READ_MEDIA_VIDEO) == PackageManager.PERMISSION_GRANTED;
        }
        return c.checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    static boolean partialGrant(Context c) {
        if (Build.VERSION.SDK_INT < 34 || granted(c)) return false;
        return c.checkSelfPermission(Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED)
                == PackageManager.PERMISSION_GRANTED;
    }

    static boolean active(Context c, Device device) {
        return optedIn(c, device) && granted(c);
    }

    static String[] permissions() {
        if (Build.VERSION.SDK_INT >= 34) {
            // Request READ_MEDIA_VISUAL_USER_SELECTED explicitly so Android 14+ does not
            // temporarily report READ_MEDIA_IMAGES/VIDEO as granted for selected-photo access.
            return new String[] {
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VIDEO,
                Manifest.permission.READ_MEDIA_VISUAL_USER_SELECTED,
                Manifest.permission.ACCESS_MEDIA_LOCATION,
            };
        }
        if (Build.VERSION.SDK_INT == 33) {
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

    /** Changes the setting for the current device; asks for media permission first if missing. */
    static void toggle(Activity a, boolean on) {
        if (on && !granted(a)) {
            a.requestPermissions(permissions(), REQUEST);
            return;
        }
        Device device = Device.current(a);
        a.getSharedPreferences("panel", Context.MODE_PRIVATE).edit()
                .putBoolean(prefKey(device), on)
                .apply();
    }

    /**
     * Prepares non-colliding DCIM mount stubs for {@code device} and returns the list of
     * {@code SLOT=HOST_PATH} arguments to pass via {@code --host-dcim}. When disabled and no
     * marker file exists, returns immediately without reading or modifying {@code DCIM/}.
     */
    static List<String> prepareAndArgs(Context c, Device device, File home, File root) {
        if (!device.ios() || home == null || root == null) return Collections.emptyList();
        File marker = new File(home, STUBS_MARKER);
        boolean on = active(c, device);
        if (!on && !marker.isFile()) return Collections.emptyList();

        Map<String, String> owned = Collections.emptyMap();
        if (marker.isFile()) {
            try {
                String text = new String(Files.readAllBytes(marker.toPath()), StandardCharsets.UTF_8);
                owned = HostPhotosPlanner.parseOwned(text);
            } catch (IOException ignored) {
                return Collections.emptyList();
            }
        }

        File dcim = new File(root, "private/var/mobile/Media/DCIM");
        if (dcim.exists() && !dcim.isDirectory()) return Collections.emptyList();
        Set<String> existing = new LinkedHashSet<>();
        Set<String> nonEmpty = new LinkedHashSet<>();
        if (dcim.isDirectory()) {
            File[] children = dcim.listFiles();
            if (children == null) return Collections.emptyList();
            for (File child : children) {
                String name = child.getName();
                existing.add(name);
                if (!child.isDirectory()) {
                    nonEmpty.add(name);
                } else {
                    String[] entries = child.list();
                    if (entries == null || entries.length > 0) nonEmpty.add(name);
                }
            }
        }

        List<String> readable = new ArrayList<>();
        if (on) {
            @SuppressWarnings("deprecation")
            File storage = Environment.getExternalStorageDirectory();
            if (storage != null) {
                for (String rel : RELATIVE_FOLDERS) {
                    File host = new File(storage, rel);
                    if (host.isDirectory() && host.canRead()) {
                        readable.add(host.getAbsolutePath());
                    }
                }
            }
        }

        HostPhotosPlanner.Plan plan = HostPhotosPlanner.plan(on, readable, existing, nonEmpty, owned);
        return HostPhotosPlanner.prepareStubs(
                dcim,
                marker,
                on,
                plan,
                owned,
                stub -> {
                    try {
                        Os.chmod(stub.getPath(), 0755);
                        return true;
                    } catch (ErrnoException ignored) {
                        return false;
                    }
                },
                HostPhotos::writeMarkerAtomic);
    }

    private static boolean writeMarkerAtomic(File marker, String content) {
        File parent = marker.getParentFile();
        if (parent != null && !parent.isDirectory() && !parent.mkdirs()) return false;
        File tmp = new File(parent, marker.getName() + ".tmp");
        try {
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(content.getBytes(StandardCharsets.UTF_8));
                fos.getFD().sync();
            }
            if (!tmp.renameTo(marker)) {
                tmp.delete();
                return false;
            }
            return true;
        } catch (IOException e) {
            tmp.delete();
            return false;
        }
    }
}

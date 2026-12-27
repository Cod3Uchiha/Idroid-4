// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.app.Activity;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.widget.Toast;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/**
 * "Send to iOS" in Android's share sheet, for files: they go to the "From Android" folder of
 * On My iPhone in iOS's Files app (IosFiles). Nothing of its own shows; a toast says what
 * happened. iOS need not be running: the Files app shows the files when it looks.
 */
public final class SendActivity extends Activity {
    @Override
    protected void attachBaseContext(android.content.Context base) {
        super.attachBaseContext(AppLanguage.wrap(base));
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        // Recreated (the manifest keeps it through rotation and resizing; this is for the rest):
        // the first instance's copy is still running, and the share is not taken twice.
        if (savedInstanceState != null) {
            finish();
            return;
        }
        if (Setup.needed(this)) {
            Toast.makeText(this, R.string.ipa_no_ios, Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        Intent intent = getIntent();
        ArrayList<Uri> files = SharedFiles.files(intent);
        if (files.isEmpty()) {
            finish();
            return;
        }
        File storage = IosFiles.localStorage(this);
        if (storage == null) {
            Toast.makeText(this, R.string.send_no_files_app, Toast.LENGTH_LONG).show();
            finish();
            return;
        }
        // Read while this activity lives: the permission to read the files is its.
        Handler main = new Handler(Looper.getMainLooper());
        new Thread(() -> {
            File dir = new File(storage, getString(R.string.send_folder));
            dir.mkdirs();
            IosFiles.shared(dir);
            discardParts(dir);
            int done = 0;
            for (Uri u : files) if (copy(u, dir)) done++;
            int n = done;
            main.post(() -> {
                Toast.makeText(this, getResources().getQuantityString(R.plurals.send_files_done, n, n, files.size()),
                        Toast.LENGTH_LONG).show();
                finish();
            });
        }, "send").start();
    }

    private boolean copy(Uri u, File dir) {
        String name = Installer.displayName(this, u);
        if (name == null || name.isEmpty()) name = u.getLastPathSegment();
        if (name == null || name.isEmpty()) name = "file";
        name = name.replace('/', '_');
        if (name.startsWith(".")) name = "_" + name;
        try (InputStream in = getContentResolver().openInputStream(u)) {
            if (in == null) throw new IOException("no stream");
            receive(in, dir, name);
            return true;
        } catch (IOException | SecurityException e) {
            return false;
        }
    }

    // iOS's Files app leaves out names that start with a dot.
    private static final String PART = ".send-", UUID_PATTERN = "[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}";
    private static final Set<String> writing = new HashSet<>();

    /**
     * The stream's file in `dir`, under its own name only once it is whole: while iOS is off
     * nothing keeps this process after the user has left, so Android can end it half way, and a
     * short file would look like the one that was shared.
     */
    static File receive(InputStream in, File dir, String name) throws IOException {
        File part = new File(dir, PART + UUID.randomUUID());
        synchronized (writing) { writing.add(part.getName()); }
        try {
            try (OutputStream out = new FileOutputStream(part)) {
                byte[] buf = new byte[1 << 16];
                for (int r; (r = in.read(buf)) > 0; ) out.write(buf, 0, r);
            }
            IosFiles.shared(part);
            synchronized (writing) {
                File f = new File(dir, name);
                for (int k = 2; f.exists(); k++) {
                    int dot = name.lastIndexOf('.');
                    f = new File(dir, (dot > 0 ? name.substring(0, dot) : name) + " (" + k + ")" + (dot > 0 ? name.substring(dot) : ""));
                }
                if (!part.renameTo(f)) throw new IOException("cannot rename " + part);
                return f;
            }
        } finally {
            part.delete();
            synchronized (writing) { writing.remove(part.getName()); }
        }
    }

    /** What an earlier process was ended in the middle of; not another send's of this one. */
    static void discardParts(File dir) {
        String[] names = dir.list();
        if (names == null) return;
        synchronized (writing) {
            for (String n : names) if (n.matches("\\" + PART + UUID_PATTERN) && !writing.contains(n)) new File(dir, n).delete();
        }
    }
}

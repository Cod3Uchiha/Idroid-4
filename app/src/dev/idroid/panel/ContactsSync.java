// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.content.ContentUris;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.net.Uri;
import android.provider.ContactsContract;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Base64;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Optional one-way read-only Android -> iOS contacts bridge.
 *
 * Off by default. Turning it on in Settings requests READ_CONTACTS (never WRITE_CONTACTS),
 * stages a deduplicated JSON snapshot inside the guest's Caches directory, and wakes
 * idroid-daemon with 'K' so the guest applies the diff via Contacts.framework (CNContactStore).
 * Only aggregate counts are logged — never personal contact data.
 */
final class ContactsSync {
    static final int REQUEST = 44;  // Activity.requestPermissions' code
    private static final String KEY = "android-contacts";  // the "panel" preferences' key
    private static final String TAG = "iDroid";
    private static final String JSON_NAME = "idroid-contacts.json";
    private static final String SHA_NAME = "idroid-contacts.sha256";
    private static final String STAMP_NAME = "idroid-contacts.stamp";
    private static final byte WAKE_CONTACTS = 'K';
    private static final AtomicBoolean SYNC_QUEUED = new AtomicBoolean(false);

    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "contacts-sync");
        t.setDaemon(true);
        return t;
    });

    private ContactsSync() { }

    static boolean supported(Context c) {
        return Device.current(c).ios();
    }

    static boolean optedIn(Context c) {
        return supported(c) && c.getSharedPreferences("panel", Context.MODE_PRIVATE).getBoolean(KEY, false);
    }

    static boolean granted(Context c) {
        return c.checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED;
    }

    static boolean active(Context c) {
        return optedIn(c) && granted(c);
    }

    /** Changes the setting; to turn it on, READ_CONTACTS is asked for first if missing. */
    static void toggle(Activity a, boolean on) {
        if (on && !granted(a)) {
            a.requestPermissions(new String[] {Manifest.permission.READ_CONTACTS}, REQUEST);
            return;
        }
        a.getSharedPreferences("panel", Context.MODE_PRIVATE).edit().putBoolean(KEY, on).apply();
        if (on) syncAsync(a);
    }

    static void syncAsync(Context c) {
        if (c == null) return;
        Context app = c.getApplicationContext();
        if (!active(app)) return;
        Device device = Device.current(app);
        if (!SYNC_QUEUED.compareAndSet(false, true)) return;
        File root = new File(device.home(app), "root");
        EXECUTOR.execute(() -> {
            try {
                sync(app, root);
            } finally {
                SYNC_QUEUED.set(false);
            }
        });
    }

    static void sync(Context c, File root) {
        if (c == null || root == null || !root.isDirectory()) return;
        if (!active(c)) return;
        try {
            File cacheDir = new File(root, "private/var/mobile/Library/Caches");
            if (!cacheDir.isDirectory() && !cacheDir.mkdirs()) return;

            File jsonFile = new File(cacheDir, JSON_NAME);
            File shaFile = new File(cacheDir, SHA_NAME);
            File stampFile = new File(cacheDir, STAMP_NAME);

            String stamp = readContactsStamp(c);
            if (stamp != null && jsonFile.isFile() && shaFile.isFile() && stampFile.isFile()) {
                String existingStamp = new String(Files.readAllBytes(stampFile.toPath()), StandardCharsets.UTF_8).trim();
                if (stamp.equals(existingStamp)) return;
            }

            JSONArray contacts = readContacts(c);
            String payloadSha = ContactsFormatting.sha256Hex(contacts.toString());

            if (jsonFile.isFile() && shaFile.isFile()) {
                String existing = new String(Files.readAllBytes(shaFile.toPath()), StandardCharsets.UTF_8).trim();
                if (payloadSha.equals(existing)) {
                    if (stamp != null) writeTextAtomic(stampFile, stamp + "\n");
                    return;
                }
            }

            JSONObject doc = new JSONObject();
            doc.put("sha256", payloadSha);
            doc.put("contacts", contacts);
            byte[] bytes = doc.toString().getBytes(StandardCharsets.UTF_8);

            File tmp = new File(cacheDir, JSON_NAME + ".tmp");
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                fos.write(bytes);
                fos.getFD().sync();
            }
            try { Os.chmod(tmp.getPath(), 0644); } catch (ErrnoException ignored) { }
            if (!tmp.renameTo(jsonFile)) {
                //noinspection ResultOfMethodCallIgnored
                tmp.delete();
                return;
            }

            writeTextAtomic(shaFile, payloadSha + "\n");
            if (stamp != null) writeTextAtomic(stampFile, stamp + "\n");

            Log.i(TAG, "contacts-sync: staged " + contacts.length() + " contacts");
            wakeDaemon(new File(root, "private/var/mobile/Media/iDroidInbox"));
        } catch (SecurityException e) {
            Log.w(TAG, "contacts-sync: READ_CONTACTS denied");
        } catch (Exception e) {
            Log.w(TAG, "contacts-sync: failed: " + e.getMessage());
        }
    }

    private static void writeTextAtomic(File target, String text) throws IOException {
        File tmp = new File(target.getParentFile(), target.getName() + ".tmp");
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(text.getBytes(StandardCharsets.UTF_8));
            fos.getFD().sync();
        }
        try { Os.chmod(tmp.getPath(), 0644); } catch (ErrnoException ignored) { }
        if (!tmp.renameTo(target)) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    private static String readContactsStamp(Context c) {
        String[] projection = {
                ContactsContract.Contacts._ID,
                ContactsContract.Contacts.CONTACT_LAST_UPDATED_TIMESTAMP,
                ContactsContract.Contacts.PHOTO_ID
        };
        try (Cursor cur = c.getContentResolver().query(
                ContactsContract.Contacts.CONTENT_URI, projection, null, null, null)) {
            if (cur == null) return null;
            ContactsFormatting.StampBuilder sb = new ContactsFormatting.StampBuilder();
            while (cur.moveToNext()) {
                long id = cur.getLong(0);
                long updated = cur.isNull(1) ? 0L : cur.getLong(1);
                long photoId = cur.isNull(2) ? 0L : cur.getLong(2);
                sb.add(id, updated, photoId);
            }
            return sb.build();
        }
    }

    private static void wakeDaemon(File inbox) {
        File wake = new File(inbox, ".wake");
        try {
            FileDescriptor fd = Os.open(wake.getPath(),
                    OsConstants.O_WRONLY | OsConstants.O_NONBLOCK | OsConstants.O_NOFOLLOW | OsConstants.O_CLOEXEC, 0);
            try {
                if (OsConstants.S_ISFIFO(Os.fstat(fd).st_mode)) {
                    Os.write(fd, new byte[]{WAKE_CONTACTS}, 0, 1);
                }
            } finally {
                Os.close(fd);
            }
        } catch (ErrnoException | IOException ignored) {
            // Guest not booted yet; daemon will sync on startup.
        }
    }

    private static final class ContactData {
        final long rawId;
        final String id;
        String fn = "";
        String given = "";
        String family = "";
        String middle = "";
        String prefix = "";
        String suffix = "";
        String nickname = "";
        String org = "";
        String title = "";
        String bday = "";
        final Map<String, String[]> phones = new LinkedHashMap<>();  // normKey -> {value, type}
        final Map<String, String[]> emails = new LinkedHashMap<>();  // lower -> {value, type}
        final List<String> urls = new ArrayList<>();
        final List<String> notes = new ArrayList<>();
        final List<String[]> addrs = new ArrayList<>(); // {type, street, city, state, zip, country}
        byte[] photoBlob = null;
        boolean hasPhoto = false;

        ContactData(long rawId) {
            this.rawId = rawId;
            this.id = Long.toString(rawId);
        }
    }

    private static JSONArray readContacts(Context c) throws JSONException {
        String[] projection = {
                ContactsContract.Data.CONTACT_ID,
                ContactsContract.Data.DISPLAY_NAME,
                ContactsContract.Data.MIMETYPE,
                ContactsContract.Data.DATA1,
                ContactsContract.Data.DATA2,
                ContactsContract.Data.DATA3,
                ContactsContract.Data.DATA4,
                ContactsContract.Data.DATA5,
                ContactsContract.Data.DATA6,
                ContactsContract.Data.DATA7,
                ContactsContract.Data.DATA8,
                ContactsContract.Data.DATA9,
                ContactsContract.Data.DATA10,
                ContactsContract.Data.DATA15
        };

        Map<Long, ContactData> byId = new TreeMap<>();
        try (Cursor cur = c.getContentResolver().query(
                ContactsContract.Data.CONTENT_URI, projection, null, null, null)) {
            if (cur == null) return new JSONArray();
            while (cur.moveToNext()) {
                long rawId = cur.getLong(0);
                ContactData cd = byId.get(rawId);
                if (cd == null) {
                    cd = new ContactData(rawId);
                    byId.put(rawId, cd);
                }
                String displayName = ContactsFormatting.trimOrEmpty(cur.getString(1));
                if (!displayName.isEmpty() && cd.fn.isEmpty()) cd.fn = displayName;
                String mt = ContactsFormatting.trimOrEmpty(cur.getString(2));
                String d1 = ContactsFormatting.trimOrEmpty(cur.getString(3));
                String d2 = ContactsFormatting.trimOrEmpty(cur.getString(4));
                String d3 = ContactsFormatting.trimOrEmpty(cur.getString(5));
                String d4 = ContactsFormatting.trimOrEmpty(cur.getString(6));
                String d5 = ContactsFormatting.trimOrEmpty(cur.getString(7));
                String d6 = ContactsFormatting.trimOrEmpty(cur.getString(8));
                String d7 = ContactsFormatting.trimOrEmpty(cur.getString(9));
                String d8 = ContactsFormatting.trimOrEmpty(cur.getString(10));
                String d9 = ContactsFormatting.trimOrEmpty(cur.getString(11));
                String d10 = ContactsFormatting.trimOrEmpty(cur.getString(12));

                switch (mt) {
                    case ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE:
                        if (!d1.isEmpty()) cd.fn = d1;
                        if (!d2.isEmpty()) cd.given = d2;
                        if (!d3.isEmpty()) cd.family = d3;
                        if (!d4.isEmpty()) cd.prefix = d4;
                        if (!d5.isEmpty()) cd.middle = d5;
                        if (!d6.isEmpty()) cd.suffix = d6;
                        break;
                    case ContactsContract.CommonDataKinds.Phone.CONTENT_ITEM_TYPE:
                        if (!d1.isEmpty()) {
                            String normKey = ContactsFormatting.phoneNormKey(d1);
                            if (!normKey.isEmpty()) {
                                String type = ContactsFormatting.phoneType(d2);
                                String[] prev = cd.phones.get(normKey);
                                boolean prefer = prev == null
                                        || ((d1.indexOf('+') >= 0 || d1.indexOf(' ') >= 0)
                                        && !(prev[0].indexOf('+') >= 0 && prev[0].indexOf(' ') >= 0));
                                if (prefer) cd.phones.put(normKey, new String[]{d1, type});
                            }
                        }
                        break;
                    case ContactsContract.CommonDataKinds.Email.CONTENT_ITEM_TYPE:
                        if (!d1.isEmpty()) {
                            String type = ContactsFormatting.emailType(d2);
                            cd.emails.put(d1.toLowerCase(Locale.ROOT), new String[]{d1, type});
                        }
                        break;
                    case ContactsContract.CommonDataKinds.Organization.CONTENT_ITEM_TYPE:
                        if (!d1.isEmpty()) cd.org = d1;
                        if (!d4.isEmpty()) cd.title = d4;
                        break;
                    case ContactsContract.CommonDataKinds.Nickname.CONTENT_ITEM_TYPE:
                        if (!d1.isEmpty()) cd.nickname = d1;
                        break;
                    case ContactsContract.CommonDataKinds.Event.CONTENT_ITEM_TYPE:
                        if ("3".equals(d2) && ContactsFormatting.isValidBirthday(d1)) cd.bday = d1;
                        break;
                    case ContactsContract.CommonDataKinds.Website.CONTENT_ITEM_TYPE:
                        if (!d1.isEmpty() && !cd.urls.contains(d1)) cd.urls.add(d1);
                        break;
                    case ContactsContract.CommonDataKinds.Note.CONTENT_ITEM_TYPE:
                        if (!d1.isEmpty() && !cd.notes.contains(d1)) cd.notes.add(d1);
                        break;
                    case ContactsContract.CommonDataKinds.StructuredPostal.CONTENT_ITEM_TYPE: {
                        String type = ContactsFormatting.postalType(d2);
                        if (!d4.isEmpty() || !d7.isEmpty() || !d9.isEmpty() || !d10.isEmpty()) {
                            cd.addrs.add(new String[]{type, d4, d7, d8, d9, d10});
                        } else if (!d1.isEmpty()) {
                            cd.addrs.add(new String[]{type, d1, "", "", "", ""});
                        }
                        break;
                    }
                    case ContactsContract.CommonDataKinds.Photo.CONTENT_ITEM_TYPE: {
                        cd.hasPhoto = true;
                        if (cd.photoBlob == null) {
                            byte[] blob = cur.getBlob(13);
                            if (blob != null && blob.length > 0) cd.photoBlob = blob;
                        }
                        break;
                    }
                    default:
                        break;
                }
            }
        }

        JSONArray out = new JSONArray();
        for (ContactData cd : byId.values()) {
            if (cd.fn.isEmpty() && cd.given.isEmpty() && cd.family.isEmpty()
                    && cd.phones.isEmpty() && cd.emails.isEmpty() && cd.org.isEmpty()) {
                continue;
            }
            JSONObject obj = new JSONObject();
            obj.put("id", cd.id);
            obj.put("fn", cd.fn);
            obj.put("given", cd.given);
            obj.put("family", cd.family);
            obj.put("middle", cd.middle);
            obj.put("prefix", cd.prefix);
            obj.put("suffix", cd.suffix);
            obj.put("nickname", cd.nickname);
            obj.put("org", cd.org);
            obj.put("title", cd.title);
            obj.put("bday", cd.bday);

            JSONArray phones = new JSONArray();
            for (String[] p : cd.phones.values()) {
                JSONObject po = new JSONObject();
                po.put("value", p[0]);
                po.put("type", p[1]);
                phones.put(po);
            }
            obj.put("phones", phones);

            JSONArray emails = new JSONArray();
            for (String[] e : cd.emails.values()) {
                JSONObject eo = new JSONObject();
                eo.put("value", e[0]);
                eo.put("type", e[1]);
                emails.put(eo);
            }
            obj.put("emails", emails);

            Collections.sort(cd.urls);
            JSONArray urls = new JSONArray();
            for (String u : cd.urls) urls.put(u);
            obj.put("urls", urls);

            JSONArray addrs = new JSONArray();
            for (String[] a : cd.addrs) {
                JSONObject ao = new JSONObject();
                ao.put("type", a[0]);
                ao.put("street", a[1]);
                ao.put("city", a[2]);
                ao.put("state", a[3]);
                ao.put("zip", a[4]);
                ao.put("country", a[5]);
                addrs.put(ao);
            }
            obj.put("addrs", addrs);

            StringBuilder noteBuf = new StringBuilder();
            for (int i = 0; i < cd.notes.size(); i++) {
                if (i > 0) noteBuf.append('\n');
                noteBuf.append(cd.notes.get(i));
            }
            obj.put("note", noteBuf.toString());
            obj.put("img", buildAvatarBase64(c, cd));

            obj.put("hash", ContactsFormatting.sha256Hex(obj.toString()));
            out.put(obj);
        }
        return out;
    }

    private static String buildAvatarBase64(Context c, ContactData cd) {
        if (!cd.hasPhoto && (cd.photoBlob == null || cd.photoBlob.length == 0)) return "";
        Bitmap raw = null;
        if (cd.hasPhoto) {
            Uri uri = ContentUris.withAppendedId(ContactsContract.Contacts.CONTENT_URI, cd.rawId);
            try (InputStream is = ContactsContract.Contacts.openContactPhotoInputStream(
                    c.getContentResolver(), uri, true)) {
                if (is != null) raw = BitmapFactory.decodeStream(is);
            } catch (Exception ignored) {
                raw = null;
            }
        }
        if (raw == null && cd.photoBlob != null && cd.photoBlob.length > 0) {
            raw = BitmapFactory.decodeByteArray(cd.photoBlob, 0, cd.photoBlob.length);
        }
        if (raw == null) return "";
        int w = raw.getWidth();
        int h = raw.getHeight();
        int side = Math.min(w, h);
        int outSide = Math.min(side, 1024);
        Bitmap cropped = raw;
        if (w != h) {
            cropped = Bitmap.createBitmap(raw, (w - side) / 2, (h - side) / 2, side, side);
        }
        Bitmap finalBmp = cropped;
        if (side > 1024) {
            finalBmp = Bitmap.createScaledBitmap(cropped, outSide, outSide, true);
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        finalBmp.compress(Bitmap.CompressFormat.JPEG, 92, baos);
        if (finalBmp != cropped) finalBmp.recycle();
        if (cropped != raw) cropped.recycle();
        raw.recycle();
        return Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP);
    }
}

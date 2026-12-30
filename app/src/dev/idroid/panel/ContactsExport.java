// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.content.ContentResolver;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.provider.ContactsContract;
import android.util.Log;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Exports Android contacts as a UTF-8 vCard 3.0 file ("Android Contacts.vcf") into iOS's
 * Files app ("On My iPhone -> From Android"), where iOS imports them natively into Contacts.
 * Off and untouched until the user taps the row and grants READ_CONTACTS.
 */
final class ContactsExport {
    static final int REQUEST = 44;  // Activity.requestPermissions' code
    private static final String TAG = "iDroid";
    private static final String FILE_NAME = "Android Contacts.vcf";

    private ContactsExport() { }

    static boolean supported(Context c) {
        return Device.current(c) == Device.PHONE;
    }

    static boolean granted(Context c) {
        return c.checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED;
    }

    static void start(Activity a) {
        if (!supported(a)) return;
        if (!granted(a)) {
            a.requestPermissions(new String[] {Manifest.permission.READ_CONTACTS}, REQUEST);
            return;
        }
        File storage = IosFiles.localStorage(a, Device.PHONE);
        if (storage == null) {
            Dialogs.builder(a)
                    .setTitle(R.string.contacts_export)
                    .setMessage(R.string.send_no_files_app)
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
            return;
        }
        Context app = a.getApplicationContext();
        String folderName = a.getString(R.string.send_folder);
        new Thread(() -> {
            int count;
            String error = null;
            try {
                List<VCardBuilder.Contact> contacts = readContacts(app.getContentResolver());
                count = contacts.size();
                if (count > 0) {
                    String vcf = VCardBuilder.build(contacts);
                    File dir = new File(storage, folderName);
                    dir.mkdirs();
                    IosFiles.shared(dir);
                    File parts = new File(Device.PHONE.home(app), SendActivity.PARTS);
                    parts.mkdirs();
                    SendActivity.receive(
                            new ByteArrayInputStream(vcf.getBytes(StandardCharsets.UTF_8)),
                            parts, dir, FILE_NAME);
                }
            } catch (IOException | RuntimeException e) {
                Log.w(TAG, "ContactsExport failed: " + e);
                count = 0;
                error = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            }
            int finalCount = count;
            String finalError = error;
            a.runOnUiThread(() -> {
                if (a.isFinishing() || a.isDestroyed()) return;
                String msg;
                if (finalError != null) {
                    msg = a.getString(R.string.contacts_export_failed, finalError);
                } else if (finalCount == 0) {
                    msg = a.getString(R.string.contacts_export_empty);
                } else {
                    msg = a.getString(R.string.contacts_export_done, finalCount, folderName, FILE_NAME);
                }
                Dialogs.builder(a)
                        .setTitle(R.string.contacts_export)
                        .setMessage(msg)
                        .setPositiveButton(android.R.string.ok, null)
                        .show();
            });
        }, "contacts-export").start();
    }

    private static final class MutableContact {
        String displayName = "";
        String familyName = "";
        String givenName = "";
        String middleName = "";
        String prefix = "";
        String suffix = "";
        final List<String> phones = new ArrayList<>();
        final List<String> emails = new ArrayList<>();
    }

    private static List<VCardBuilder.Contact> readContacts(ContentResolver cr) {
        Map<Long, MutableContact> byId = new LinkedHashMap<>();

        String[] nameCols = {
                ContactsContract.Data.CONTACT_ID,
                ContactsContract.Data.DISPLAY_NAME,
                ContactsContract.CommonDataKinds.StructuredName.FAMILY_NAME,
                ContactsContract.CommonDataKinds.StructuredName.GIVEN_NAME,
                ContactsContract.CommonDataKinds.StructuredName.MIDDLE_NAME,
                ContactsContract.CommonDataKinds.StructuredName.PREFIX,
                ContactsContract.CommonDataKinds.StructuredName.SUFFIX,
        };
        try (Cursor c = cr.query(
                ContactsContract.Data.CONTENT_URI,
                nameCols,
                ContactsContract.Data.MIMETYPE + "=?",
                new String[] {ContactsContract.CommonDataKinds.StructuredName.CONTENT_ITEM_TYPE},
                ContactsContract.Data.DISPLAY_NAME + " ASC")) {
            while (c != null && c.moveToNext()) {
                long id = c.getLong(0);
                MutableContact mc = byId.computeIfAbsent(id, k -> new MutableContact());
                mc.displayName = safe(c.getString(1));
                mc.familyName = safe(c.getString(2));
                mc.givenName = safe(c.getString(3));
                mc.middleName = safe(c.getString(4));
                mc.prefix = safe(c.getString(5));
                mc.suffix = safe(c.getString(6));
            }
        }

        try (Cursor c = cr.query(
                ContactsContract.CommonDataKinds.Phone.CONTENT_URI,
                new String[] {
                        ContactsContract.CommonDataKinds.Phone.CONTACT_ID,
                        ContactsContract.CommonDataKinds.Phone.DISPLAY_NAME,
                        ContactsContract.CommonDataKinds.Phone.NUMBER,
                },
                null, null, null)) {
            while (c != null && c.moveToNext()) {
                long id = c.getLong(0);
                String num = safe(c.getString(2));
                if (num.isEmpty()) continue;
                MutableContact mc = byId.computeIfAbsent(id, k -> new MutableContact());
                if (mc.displayName.isEmpty()) mc.displayName = safe(c.getString(1));
                if (!mc.phones.contains(num)) mc.phones.add(num);
            }
        }

        try (Cursor c = cr.query(
                ContactsContract.CommonDataKinds.Email.CONTENT_URI,
                new String[] {
                        ContactsContract.CommonDataKinds.Email.CONTACT_ID,
                        ContactsContract.CommonDataKinds.Email.DISPLAY_NAME,
                        ContactsContract.CommonDataKinds.Email.ADDRESS,
                },
                null, null, null)) {
            while (c != null && c.moveToNext()) {
                long id = c.getLong(0);
                String email = safe(c.getString(2));
                if (email.isEmpty()) continue;
                MutableContact mc = byId.computeIfAbsent(id, k -> new MutableContact());
                if (mc.displayName.isEmpty()) mc.displayName = safe(c.getString(1));
                if (!mc.emails.contains(email)) mc.emails.add(email);
            }
        }

        List<VCardBuilder.Contact> out = new ArrayList<>(byId.size());
        for (MutableContact mc : byId.values()) {
            if (mc.phones.isEmpty() && mc.emails.isEmpty()) continue;
            out.add(new VCardBuilder.Contact(
                    mc.displayName, mc.familyName, mc.givenName, mc.middleName,
                    mc.prefix, mc.suffix, mc.phones, mc.emails));
        }
        return out;
    }

    private static String safe(String s) {
        return s == null ? "" : s.trim();
    }
}

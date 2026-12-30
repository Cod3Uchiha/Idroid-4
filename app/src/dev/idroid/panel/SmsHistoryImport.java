// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.content.Context;
import android.content.pm.PackageManager;
import android.database.Cursor;
import android.database.sqlite.SQLiteDatabase;
import android.database.sqlite.SQLiteStatement;
import android.net.Uri;
import android.os.SystemClock;
import android.util.Log;

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * One-shot offline import of Android SMS history (inbox + sent) into iOS's Messages database
 * (sms.db). Refuses to run while iOS is running, blocks Kernel.boot() while active so
 * IMDPersistenceAgent can never race with SQLite writes, opens sms.db with
 * NO_LOCALIZED_COLLATORS so Android never adds android_metadata, backs up sms.db first,
 * temporarily drops and restores custom-function chat triggers (verify_chat_insert /
 * verify_chat_update), verifies the checkpoint and row counts, and deduplicates rows using
 * deterministic GUIDs.
 */
final class SmsHistoryImport {
    static final int REQUEST = 45;  // Activity.requestPermissions' code
    private static final String TAG = "iDroid";
    private static final Uri SMS_URI = Uri.parse("content://sms");
    private static final int TYPE_SENT = 2;
    private static final int PROGRESS_STEP = 200;
    private static final AtomicBoolean active = new AtomicBoolean(false);

    private interface Progress {
        void update(int done, int total);
    }

    private SmsHistoryImport() { }

    static boolean busy() {
        return active.get();
    }

    static boolean supported(Context c) {
        return Device.current(c) == Device.PHONE
                && c.getPackageManager().hasSystemFeature(PackageManager.FEATURE_TELEPHONY);
    }

    static boolean granted(Context c) {
        return c.checkSelfPermission(Manifest.permission.READ_SMS) == PackageManager.PERMISSION_GRANTED;
    }

    private static File smsDir(Context c) {
        return new File(Device.PHONE.home(c), "root/private/var/mobile/Library/SMS");
    }

    static void start(Activity a) {
        if (!supported(a)) return;
        if (busy()) {
            Dialogs.builder(a)
                    .setTitle(R.string.sms_import)
                    .setMessage(R.string.sms_import_busy)
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
            return;
        }
        if (Kernel.running(a)) {
            Dialogs.builder(a)
                    .setTitle(R.string.sms_import)
                    .setMessage(R.string.sms_import_ios_running)
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
            return;
        }
        if (!granted(a)) {
            a.requestPermissions(new String[] {Manifest.permission.READ_SMS}, REQUEST);
            return;
        }
        File dbFile = new File(smsDir(a), "sms.db");
        if (!dbFile.isFile()) {
            Dialogs.builder(a)
                    .setTitle(R.string.sms_import)
                    .setMessage(R.string.sms_import_no_db)
                    .setPositiveButton(android.R.string.ok, null)
                    .show();
            return;
        }
        Dialogs.builder(a)
                .setTitle(R.string.sms_import_confirm_title)
                .setMessage(R.string.sms_import_confirm_body)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.sms_import_confirm_action, (d, which) -> runImport(a))
                .show();
    }

    private static void runImport(Activity a) {
        Context app = a.getApplicationContext();
        // Hold Kernel.class briefly so Kernel.boot() cannot start between running() and active=true.
        synchronized (Kernel.class) {
            if (active.get()) {
                Dialogs.builder(a)
                        .setTitle(R.string.sms_import)
                        .setMessage(R.string.sms_import_busy)
                        .setPositiveButton(android.R.string.ok, null)
                        .show();
                return;
            }
            if (Kernel.running(app)) {
                Dialogs.builder(a)
                        .setTitle(R.string.sms_import)
                        .setMessage(R.string.sms_import_ios_running)
                        .setPositiveButton(android.R.string.ok, null)
                        .show();
                return;
            }
            active.set(true);
        }

        Dialogs.Modal progressDialog = Dialogs.builder(a)
                .setTitle(R.string.sms_import)
                .setMessage(R.string.sms_import_preparing)
                .setCancelable(false)
                .create();
        progressDialog.setCanceledOnTouchOutside(false);
        if (!a.isFinishing() && !a.isDestroyed()) {
            progressDialog.show();
        }

        File dir = smsDir(app);
        File dbFile = new File(dir, "sms.db");
        long startedAt = SystemClock.elapsedRealtime();
        new Thread(() -> {
            int imported = 0;
            int skipped = 0;
            String error = null;
            File rollbackDir = new File(dir, "idroid-rollback-" + System.currentTimeMillis());
            boolean backedUp = false;
            try {
                backupDbFiles(dir, rollbackDir);
                backedUp = true;
                File firstBackup = new File(dir, "idroid-import-bak");
                if (!new File(firstBackup, "sms.db").isFile()) {
                    backupDbFiles(dir, firstBackup);
                }
                int[] counts = importInto(app, dbFile, (done, total) -> a.runOnUiThread(() -> {
                    if (a.isFinishing() || a.isDestroyed() || !progressDialog.isShowing()) return;
                    progressDialog.setMessage(a.getString(R.string.sms_import_progress, done, total));
                }));
                imported = counts[0];
                skipped = counts[1];
                deleteTree(rollbackDir);
                Log.i(TAG, "SmsHistoryImport finished: imported=" + imported
                        + " skipped=" + skipped
                        + " elapsedMs=" + (SystemClock.elapsedRealtime() - startedAt));
            } catch (IOException | RuntimeException e) {
                Log.w(TAG, "SmsHistoryImport failed: " + e);
                error = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
                if (backedUp) {
                    restoreDbFiles(rollbackDir, dir);
                    deleteTree(rollbackDir);
                }
            } finally {
                active.set(false);
            }
            int finalImported = imported;
            int finalSkipped = skipped;
            String finalError = error;
            a.runOnUiThread(() -> {
                if (progressDialog.isShowing()) {
                    try {
                        progressDialog.dismiss();
                    } catch (IllegalArgumentException ignored) { }
                }
                if (a.isFinishing() || a.isDestroyed()) return;
                String msg = finalError != null
                        ? a.getString(R.string.sms_import_failed, finalError)
                        : a.getString(R.string.sms_import_done, finalImported, finalSkipped);
                Dialogs.builder(a)
                        .setTitle(R.string.sms_import)
                        .setMessage(msg)
                        .setPositiveButton(android.R.string.ok, null)
                        .show();
            });
        }, "sms-import").start();
    }

    private static int[] importInto(Context app, File dbFile, Progress progress) throws IOException {
        int imported = 0;
        int skipped = 0;
        int beforeCount;
        String accountGuid = "";
        int flags = SQLiteDatabase.OPEN_READWRITE | SQLiteDatabase.NO_LOCALIZED_COLLATORS;
        SQLiteDatabase db = SQLiteDatabase.openDatabase(dbFile.getPath(), null, flags);
        try {
            beforeCount = queryInt(db, "SELECT COUNT(*) FROM message");
            accountGuid = querySmsAccountGuid(db);

            List<String[]> savedTriggers = new ArrayList<>();
            try (Cursor tc = db.rawQuery(
                    "SELECT name, sql FROM sqlite_master WHERE type='trigger' AND name IN ('verify_chat_insert','verify_chat_update')",
                    null)) {
                while (tc.moveToNext()) {
                    String tName = tc.getString(0);
                    String tSql = tc.getString(1);
                    if (tName != null && tSql != null) savedTriggers.add(new String[] {tName, tSql});
                }
            }

            Map<String, Long> handleCache = new HashMap<>();
            Map<String, Long> chatCache = new HashMap<>();
            Set<Long> chatServiceDone = new HashSet<>();
            try (Cursor hc = db.rawQuery("SELECT ROWID, id FROM handle WHERE service='SMS'", null)) {
                while (hc.moveToNext()) handleCache.put(hc.getString(1), hc.getLong(0));
            }
            try (Cursor cc = db.rawQuery("SELECT ROWID, chat_identifier FROM chat WHERE service_name='SMS'", null)) {
                while (cc.moveToNext()) chatCache.put(cc.getString(1), cc.getLong(0));
            }
            try (Cursor sc = db.rawQuery("SELECT chat FROM chat_service WHERE service='SMS'", null)) {
                while (sc.moveToNext()) chatServiceDone.add(sc.getLong(0));
            }

            db.beginTransaction();
            try {
                // Drop custom-function chat triggers BEFORE compiling INSERT INTO chat statements.
                // Also remove stray android_metadata left by earlier opens without NO_LOCALIZED_COLLATORS.
                db.execSQL("DROP TABLE IF EXISTS android_metadata");
                for (String[] tr : savedTriggers) {
                    db.execSQL("DROP TRIGGER IF EXISTS \"" + tr[0] + "\"");
                }
                try (SQLiteStatement insHandle = db.compileStatement(
                             "INSERT OR IGNORE INTO handle (id, service, uncanonicalized_id) VALUES (?, 'SMS', ?)");
                     SQLiteStatement insChat = db.compileStatement(
                             "INSERT OR IGNORE INTO chat (guid, style, state, account_id, chat_identifier, service_name, account_login, group_id, original_group_id) "
                                     + "VALUES (?, 45, 3, ?, ?, 'SMS', 'E:', ?, ?)");
                     SQLiteStatement insChatHandle = db.compileStatement(
                             "INSERT OR IGNORE INTO chat_handle_join (chat_id, handle_id) VALUES (?, ?)");
                     SQLiteStatement insMessage = db.compileStatement(
                             "INSERT OR IGNORE INTO message (guid, text, handle_id, attributedBody, version, type, service, account, account_guid, error, "
                                     + "date, date_read, date_delivered, is_delivered, is_finished, is_from_me, is_read, is_sent, item_type, part_count, index_state) "
                                     + "VALUES (?, ?, ?, ?, 10, 0, 'SMS', 'E:', ?, 0, ?, ?, ?, 1, 1, ?, ?, ?, 0, 1, 0)");
                     SQLiteStatement insJoin = db.compileStatement(
                             "INSERT OR IGNORE INTO chat_message_join (chat_id, message_id, message_date) VALUES (?, ?, ?)");
                     SQLiteStatement insChatService = db.compileStatement(
                             "INSERT OR IGNORE INTO chat_service (service, chat) VALUES ('SMS', ?)")) {
                    String[] cols = {"address", "date", "type", "read", "body"};
                    try (Cursor c = app.getContentResolver().query(
                            SMS_URI, cols, "type IN (1, 2)", null, "date ASC")) {
                        int total = c != null ? c.getCount() : 0;
                        int processed = 0;
                        progress.update(0, total);
                        while (c != null && c.moveToNext()) {
                            processed++;
                            String address = SmsImportFormat.normalizeAddress(c.getString(0));
                            long dateMs = c.getLong(1);
                            int type = c.getInt(2);
                            boolean isRead = c.getInt(3) != 0;
                            String body = c.getString(4);
                            if (address == null || body == null || body.isEmpty()) {
                                skipped++;
                                if (processed % PROGRESS_STEP == 0 || processed == total) {
                                    progress.update(processed, total);
                                }
                                continue;
                            }
                            boolean fromMe = (type == TYPE_SENT);
                            String guid = SmsImportFormat.deterministicGuid(address, dateMs, fromMe, body);
                            long handleId = ensureHandle(db, insHandle, handleCache, address);
                            long chatId = ensureChat(db, insChat, insChatHandle, chatCache, address, handleId, accountGuid);
                            long appleDate = SmsImportFormat.appleDateNanos(dateMs);

                            insMessage.clearBindings();
                            insMessage.bindString(1, guid);
                            insMessage.bindString(2, body);
                            insMessage.bindLong(3, handleId);
                            insMessage.bindBlob(4, SmsImportFormat.encodeAttributedBody(body));
                            insMessage.bindString(5, accountGuid);
                            insMessage.bindLong(6, appleDate);
                            insMessage.bindLong(7, isRead ? appleDate : 0L);
                            insMessage.bindLong(8, appleDate);
                            insMessage.bindLong(9, fromMe ? 1L : 0L);
                            insMessage.bindLong(10, (fromMe || isRead) ? 1L : 0L);
                            insMessage.bindLong(11, fromMe ? 1L : 0L);
                            long msgId = insMessage.executeInsert();
                            if (msgId <= 0) {
                                skipped++;
                                if (processed % PROGRESS_STEP == 0 || processed == total) {
                                    progress.update(processed, total);
                                }
                                continue;
                            }

                            insJoin.clearBindings();
                            insJoin.bindLong(1, chatId);
                            insJoin.bindLong(2, msgId);
                            insJoin.bindLong(3, appleDate);
                            insJoin.executeInsert();

                            if (chatServiceDone.add(chatId)) {
                                insChatService.clearBindings();
                                insChatService.bindLong(1, chatId);
                                insChatService.executeInsert();
                            }

                            imported++;
                            if (processed % PROGRESS_STEP == 0 || processed == total) {
                                progress.update(processed, total);
                            }
                        }
                    }
                }
                for (String[] tr : savedTriggers) {
                    db.execSQL(tr[1]);
                }
                db.setTransactionSuccessful();
            } finally {
                db.endTransaction();
            }

            int afterCount = queryInt(db, "SELECT COUNT(*) FROM message");
            if (afterCount < beforeCount + imported) {
                throw new IOException("message count mismatch (" + afterCount + " < " + (beforeCount + imported) + ")");
            }
            if (!savedTriggers.isEmpty()) {
                int triggerCount = queryInt(db,
                        "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name IN ('verify_chat_insert','verify_chat_update')");
                if (triggerCount != savedTriggers.size()) {
                    throw new IOException("chat triggers were not restored (" + triggerCount + "/" + savedTriggers.size() + ")");
                }
            }

            int cpBusy = -1;
            int cpLog = -1;
            int cpDone = -1;
            try (Cursor cp = db.rawQuery("PRAGMA wal_checkpoint(TRUNCATE)", null)) {
                if (cp.moveToFirst()) {
                    cpBusy = cp.getInt(0);
                    cpLog = cp.getInt(1);
                    cpDone = cp.getInt(2);
                }
            }
            db.close();
            db = null;

            Log.i(TAG, "SmsHistoryImport checkpoint: busy=" + cpBusy
                    + " log=" + cpLog + " done=" + cpDone
                    + " messages=" + beforeCount + "->" + afterCount);
            if (cpBusy != 0 || cpLog != cpDone) {
                throw new IOException("WAL checkpoint incomplete (" + cpBusy + "/" + cpLog + "/" + cpDone + ")");
            }
            File dir = dbFile.getParentFile();
            new File(dir, "sms.db-wal").delete();
            new File(dir, "sms.db-shm").delete();
        } finally {
            if (db != null) db.close();
        }
        return new int[] {imported, skipped};
    }

    private static int queryInt(SQLiteDatabase db, String sql) {
        try (Cursor c = db.rawQuery(sql, null)) {
            return c.moveToFirst() ? c.getInt(0) : 0;
        }
    }

    private static String querySmsAccountGuid(SQLiteDatabase db) {
        try (Cursor c = db.rawQuery(
                "SELECT account_id FROM chat WHERE service_name='SMS' AND account_id IS NOT NULL AND account_id != '' LIMIT 1",
                null)) {
            if (c.moveToFirst()) {
                String v = c.getString(0);
                if (v != null && !v.isEmpty()) return v;
            }
        }
        try (Cursor c = db.rawQuery(
                "SELECT account_guid FROM message WHERE service='SMS' AND account_guid IS NOT NULL AND account_guid != '' LIMIT 1",
                null)) {
            if (c.moveToFirst()) {
                String v = c.getString(0);
                if (v != null && !v.isEmpty()) return v;
            }
        }
        return "";
    }

    private static long ensureHandle(SQLiteDatabase db, SQLiteStatement insHandle,
            Map<String, Long> cache, String address) {
        Long existing = cache.get(address);
        if (existing != null) return existing;
        insHandle.clearBindings();
        insHandle.bindString(1, address);
        insHandle.bindString(2, address);
        long id = insHandle.executeInsert();
        if (id <= 0) {
            try (Cursor c = db.rawQuery("SELECT ROWID FROM handle WHERE id=? AND service='SMS'",
                    new String[] {address})) {
                if (c.moveToFirst()) id = c.getLong(0);
            }
        }
        cache.put(address, id);
        return id;
    }

    private static long ensureChat(SQLiteDatabase db, SQLiteStatement insChat,
            SQLiteStatement insChatHandle, Map<String, Long> cache,
            String address, long handleId, String accountGuid) {
        Long existing = cache.get(address);
        if (existing != null) return existing;
        String guid = "any;-;" + address;
        insChat.clearBindings();
        insChat.bindString(1, guid);
        insChat.bindString(2, accountGuid);
        insChat.bindString(3, address);
        insChat.bindString(4, UUID.randomUUID().toString().toUpperCase());
        insChat.bindString(5, UUID.randomUUID().toString().toUpperCase());
        long chatId = insChat.executeInsert();
        if (chatId <= 0) {
            try (Cursor c = db.rawQuery("SELECT ROWID FROM chat WHERE chat_identifier=? AND service_name='SMS'",
                    new String[] {address})) {
                if (c.moveToFirst()) chatId = c.getLong(0);
            }
        }
        insChatHandle.clearBindings();
        insChatHandle.bindLong(1, chatId);
        insChatHandle.bindLong(2, handleId);
        insChatHandle.executeInsert();
        cache.put(address, chatId);
        return chatId;
    }

    private static void backupDbFiles(File srcDir, File dstDir) throws IOException {
        if (!dstDir.isDirectory() && !dstDir.mkdirs()) {
            throw new IOException("cannot create backup directory");
        }
        for (String name : new String[] {"sms.db", "sms.db-wal", "sms.db-shm"}) {
            File src = new File(srcDir, name);
            File dst = new File(dstDir, name);
            if (src.isFile()) {
                Files.copy(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
            } else {
                dst.delete();
            }
        }
    }

    private static void restoreDbFiles(File srcDir, File dstDir) {
        for (String name : new String[] {"sms.db", "sms.db-wal", "sms.db-shm"}) {
            File src = new File(srcDir, name);
            File dst = new File(dstDir, name);
            try {
                if (src.isFile()) {
                    Files.copy(src.toPath(), dst.toPath(), StandardCopyOption.REPLACE_EXISTING);
                } else {
                    dst.delete();
                }
            } catch (IOException e) {
                Log.w(TAG, "cannot restore " + name + ": " + e);
            }
        }
    }

    private static void deleteTree(File f) {
        if (f == null || !f.exists()) return;
        File[] children = f.listFiles();
        if (children != null) {
            for (File c : children) deleteTree(c);
        }
        f.delete();
    }
}

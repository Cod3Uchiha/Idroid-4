// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Activity;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.res.Configuration;
import android.os.Build;
import android.os.FileObserver;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.Looper;
import android.os.SystemClock;
import android.telephony.SmsManager;
import android.telephony.SubscriptionManager;
import android.util.Log;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.ArrayList;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Sends SMS from iOS's Messages app through the Android phone's SIM card. iOS's side
 * (guest/sms/Sms.m) writes each request to "send-….part" as "<number>\n<utf8 body>" and renames
 * it to "send-…". Because that cache directory is writable by other guest processes, Android
 * always asks for foreground confirmation showing the recipient and full message before calling
 * SmsManager. It deletes each request before showing the prompt (so a message is never sent
 * twice) and answers beside it with "send-….sent", "send-….dispatched", "send-….cancelled", or
 * "send-….failed".
 *
 * Off until the user turns it on in Settings and grants Android's SEND_SMS permission. The watcher
 * thread runs only while the bridge is enabled. Writes ".enabled" only while opted in with
 * permission granted, and clears any leftover requests when iDroid starts.
 */
final class GuestSms {
    static final int REQUEST = 43;  // Activity.requestPermissions' code
    private static final String TAG = "iDroid";
    private static final String KEY = "sms-bridge";  // the "panel" preferences' key
    private static final String ENABLED_FILE = ".enabled";
    private static final String STRINGS_FILE = ".strings";
    private static final String ACTION_SENT = "dev.idroid.panel.SMS_SENT";
    private static final String EXTRA_NAME = "name";
    private static final long ANSWER_MS = 180_000L;

    private static final AtomicInteger NEXT_REQ = new AtomicInteger(1);
    private static final AtomicBoolean CONFIRMING = new AtomicBoolean(false);
    private static final ConcurrentHashMap<String, Pending> IN_FLIGHT = new ConcurrentHashMap<>();
    private static GuestSms instance;
    private static long epoch;  // guarded by GuestSms.class; fences shutdown against rapid re-enable
    private static ActiveConfirmation activeConfirm;  // main thread only

    private final Context context;
    private final File dir;
    private final HandlerThread thread;
    private final Handler handler;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private FileObserver watch;
    private Object watched;
    private String awaitingName;  // guarded by GuestSms.class: request posted to UI, dialog not yet shown
    private boolean retired;      // guarded by GuestSms.class: set only when unwatch() + quitSafely() run

    private static final class ActiveConfirmation {
        final GuestSms bridge;
        final MainActivity owner;
        final String name;
        final long deadlineMs;
        final AtomicBoolean decided = new AtomicBoolean(false);
        Dialogs.Modal dialog;
        Runnable expire;

        ActiveConfirmation(GuestSms bridge, MainActivity owner, String name, long deadlineMs) {
            this.bridge = bridge;
            this.owner = owner;
            this.name = name;
            this.deadlineMs = deadlineMs;
        }

        boolean finish(boolean approve, String replySuffix) {
            if (!decided.compareAndSet(false, true)) return false;
            if (expire != null) {
                bridge.ui.removeCallbacks(expire);
                expire = null;
            }
            if (activeConfirm == this) activeConfirm = null;
            CONFIRMING.set(false);
            if (dialog != null) {
                Dialogs.Modal d = dialog;
                dialog = null;
                try {
                    if (d.isShowing()) d.dismiss();
                } catch (RuntimeException ignored) {
                }
            }
            if (!approve && replySuffix != null) {
                synchronized (GuestSms.class) {
                    if (!bridge.retired) {
                        bridge.handler.post(() -> answerStatus(bridge.dir, name, replySuffix));
                    } else if (!hasStatusReply(bridge.dir, name)) {
                        answerStatus(bridge.dir, name, replySuffix);
                    }
                }
            }
            return true;
        }
    }

    private static final class Pending {
        int remaining;
        boolean failed;

        Pending(int parts) {
            this.remaining = parts;
        }
    }

    /** Receives SmsManager's per-part result and writes .sent/.failed once all parts finish. */
    public static final class SentReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null || !ACTION_SENT.equals(intent.getAction())) return;
            String name = intent.getStringExtra(EXTRA_NAME);
            if (!GuestSmsPayload.isValidSendName(name)) return;
            Pending p = IN_FLIGHT.get(name);
            if (p == null) return;
            boolean ok = getResultCode() == Activity.RESULT_OK;
            boolean done;
            boolean sent;
            synchronized (p) {
                if (!ok) p.failed = true;
                p.remaining--;
                done = p.remaining <= 0;
                sent = !p.failed;
            }
            if (done) {
                IN_FLIGHT.remove(name);
                answer(dirOf(context), name, sent);
            }
        }
    }

    private GuestSms(Context c, File dir) {
        context = c;
        this.dir = dir;
        thread = new HandlerThread("sms");
        thread.start();
        handler = new Handler(thread.getLooper());
    }

    private static File dirOf(Context c) {
        return new File(Device.PHONE.home(c), "root/private/var/mobile/Library/Caches/dev.idroid.sms");
    }

    static boolean supported(Context c) {
        return Device.current(c) == Device.PHONE
                && c.getPackageManager().hasSystemFeature(PackageManager.FEATURE_TELEPHONY);
    }

    static boolean optedIn(Context c) {
        return supported(c) && c.getSharedPreferences("panel", Context.MODE_PRIVATE).getBoolean(KEY, false);
    }

    static boolean granted(Context c) {
        return c.checkSelfPermission(Manifest.permission.SEND_SMS) == PackageManager.PERMISSION_GRANTED;
    }

    static boolean active(Context c) {
        return optedIn(c) && granted(c);
    }

    /** Changes the setting; asks for SEND_SMS first when turning on without permission. */
    static void toggle(Activity a, boolean on) {
        if (on && !granted(a)) {
            a.requestPermissions(new String[] {Manifest.permission.SEND_SMS}, REQUEST);
            return;
        }
        a.getSharedPreferences("panel", Context.MODE_PRIVATE).edit().putBoolean(KEY, on).apply();
        Context app = a.getApplicationContext();
        if (on && granted(app)) {
            start(app);
            return;
        }
        scheduleShutdown(app, dirOf(app));
    }

    /** Dismisses and cancels an open confirmation when its owning activity leaves the foreground. */
    static void cancelConfirmation(Activity owner) {
        Runnable task = () -> {
            ActiveConfirmation cur = activeConfirm;
            if (cur == null) return;
            if (owner != null && cur.owner != owner) return;
            cur.finish(false, ".cancelled");
        };
        if (Looper.myLooper() == Looper.getMainLooper()) task.run();
        else new Handler(Looper.getMainLooper()).post(task);
    }

    /**
     * Cancels any open confirmation or queued UI prompt on the main thread first (so its
     * .cancelled reply is queued before shutdown), then serializes unwatch() on the worker thread.
     * The current instance stays registered until shutdown verifies its epoch, so a rapid
     * re-enable reuses it instead of racing FileObserver.stopWatching() against a new watch on
     * the same directory (Android shares one inotify instance across FileObservers).
     */
    private static void scheduleShutdown(Context app, File dir) {
        Runnable task = () -> {
            if (active(app)) return;
            ActiveConfirmation open = activeConfirm;
            if (open != null) open.finish(false, ".cancelled");
            GuestSms cur;
            long myEpoch;
            synchronized (GuestSms.class) {
                if (active(app)) return;
                myEpoch = ++epoch;
                cur = instance;
                if (cur != null && cur.awaitingName != null) {
                    String pending = cur.awaitingName;
                    cur.awaitingName = null;
                    CONFIRMING.set(false);
                    if (!cur.retired) {
                        cur.handler.post(() -> answerStatus(dir, pending, ".cancelled"));
                    } else if (!hasStatusReply(dir, pending)) {
                        answerStatus(dir, pending, ".cancelled");
                    }
                }
            }
            if (cur != null) {
                final GuestSms target = cur;
                boolean posted;
                synchronized (GuestSms.class) {
                    posted = !target.retired && target.handler.post(() -> {
                        synchronized (GuestSms.class) {
                            if (epoch != myEpoch || active(app) || instance != target || target.retired) {
                                return;
                            }
                            if (target.awaitingName != null) {
                                String pending = target.awaitingName;
                                target.awaitingName = null;
                                CONFIRMING.set(false);
                                if (!hasStatusReply(dir, pending)) {
                                    answerStatus(dir, pending, ".cancelled");
                                }
                            }
                            target.unwatch();
                            syncState(app, dir, false);
                            target.retired = true;
                            instance = null;
                        }
                        target.thread.quitSafely();
                    });
                }
                if (!posted && dir.isDirectory()) {
                    synchronized (GuestSms.class) {
                        if (epoch == myEpoch && !active(app) && instance == null) {
                            syncState(app, dir, false);
                        }
                    }
                }
            } else if (dir.isDirectory()) {
                synchronized (GuestSms.class) {
                    if (epoch == myEpoch && !active(app) && instance == null) {
                        syncState(app, dir, false);
                    }
                }
            }
        };
        if (Looper.myLooper() == Looper.getMainLooper()) task.run();
        else new Handler(Looper.getMainLooper()).post(task);
    }

    /** Starts watching on every iPhone boot while enabled; keeps no thread when opted out. */
    static synchronized void start(Context c) {
        Context app = c.getApplicationContext();
        File dir = dirOf(app);
        if (!active(app)) {
            scheduleShutdown(app, dir);
            return;
        }
        long myEpoch = ++epoch;
        boolean created = false;
        if (instance == null || instance.retired) {
            instance = new GuestSms(app, dir);
            created = true;
        }
        GuestSms cur = instance;
        if (created) {
            cur.handler.post(() -> clearQueuedRequests(cur.dir, false));
        }
        cur.handler.post(() -> {
            synchronized (GuestSms.class) {
                if (epoch != myEpoch || instance != cur || cur.retired) return;
            }
            cur.watch();
            syncState(cur.context, cur.dir, active(cur.context));
            writeStrings(cur.context, cur.dir);
        });
    }

    private static void syncState(Context c, File dir, boolean enabled) {
        File flag = new File(dir, ENABLED_FILE);
        if (!enabled) {
            flag.delete();
            clearQueuedRequests(dir, true);
            return;
        }
        if (!dir.isDirectory() && !dir.mkdirs()) {
            Log.w(TAG, "cannot create SMS bridge directory");
            return;
        }
        File tmp = new File(dir, ENABLED_FILE + ".new");
        try (OutputStream out = new FileOutputStream(tmp)) {
            out.write("1\n".getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            Log.w(TAG, "cannot write SMS bridge flag: " + e);
            return;
        }
        if (!tmp.renameTo(flag)) {
            tmp.delete();
            Log.w(TAG, "cannot replace SMS bridge flag");
            return;
        }
        writeStrings(c, dir);
    }

    /**
     * Deletes partial and queued request files while preserving status replies (.sent, .dispatched,
     * .failed, .cancelled) until the guest consumes them or pruneAnswers() expires them.
     */
    private static void clearQueuedRequests(File dir, boolean cancelOutstanding) {
        File[] files = dir.listFiles();
        if (files == null) return;
        for (File f : files) {
            if (!f.isFile()) continue;
            String n = f.getName();
            if (!n.startsWith("send-")) continue;
            if (n.endsWith(".part")) {
                f.delete();
            } else if (GuestSmsPayload.isValidSendName(n)) {
                f.delete();
                if (cancelOutstanding && !hasStatusReply(dir, n)) {
                    answerStatus(dir, n, ".cancelled");
                }
            }
        }
    }

    private static boolean hasStatusReply(File dir, String name) {
        return new File(dir, name + ".sent").exists()
                || new File(dir, name + ".dispatched").exists()
                || new File(dir, name + ".failed").exists()
                || new File(dir, name + ".cancelled").exists();
    }

    private static void writeStrings(Context c, File dir) {
        try {
            Context guest = guestContext(c);
            writeStrings(dir,
                    guest.getString(R.string.sms_bridge_alert_title),
                    guest.getString(android.R.string.ok),
                    guest.getString(R.string.sms_bridge_not_sent),
                    guest.getString(R.string.sms_bridge_status_unknown),
                    guest.getString(R.string.sms_bridge_invalid_number),
                    guest.getString(R.string.sms_bridge_single_recipient));
        } catch (IOException | RuntimeException e) {
            Log.w(TAG, "cannot write SMS bridge strings: " + e);
        }
    }

    private static Context guestContext(Context c) {
        Configuration config = new Configuration(c.getResources().getConfiguration());
        config.setLocales(AppLanguage.guestLocales(c));
        return c.createConfigurationContext(config);
    }

    private static void writeStrings(File dir, String title, String ok, String notSent,
                                     String statusUnknown, String invalidNumber,
                                     String singleRecipient) throws IOException {
        if (!dir.isDirectory() && !dir.mkdirs()) throw new IOException("no directory: " + dir);
        String body = "alert_title=" + oneLine(title) + "\n"
                + "ok=" + oneLine(ok) + "\n"
                + "not_sent=" + oneLine(notSent) + "\n"
                + "status_unknown=" + oneLine(statusUnknown) + "\n"
                + "invalid_number=" + oneLine(invalidNumber) + "\n"
                + "single_recipient=" + oneLine(singleRecipient) + "\n";
        File target = new File(dir, STRINGS_FILE);
        File tmp = new File(dir, STRINGS_FILE + ".new");
        try (OutputStream out = new FileOutputStream(tmp)) {
            out.write(body.getBytes(StandardCharsets.UTF_8));
        }
        if (!tmp.renameTo(target)) {
            tmp.delete();
            throw new IOException("cannot replace " + target);
        }
    }

    private static String oneLine(String s) {
        if (s == null) return "";
        return s.replace('\r', ' ').replace('\n', ' ');
    }

    @SuppressWarnings("deprecation")  // FileObserver(File, int) is Android 10's
    private void watch() {
        if (watch != null && watched != null && watched.equals(key())) return;
        unwatch();
        if (!dir.isDirectory() && !dir.mkdirs()) {
            Log.w(TAG, "no directory for SMS bridge");
            return;
        }
        watch = new FileObserver(dir.getPath(),
                FileObserver.MOVED_TO | FileObserver.DELETE_SELF | FileObserver.MOVE_SELF) {
            @Override
            public void onEvent(int event, String path) {
                if ((event & (FileObserver.DELETE_SELF | FileObserver.MOVE_SELF)) != 0)
                    handler.post(() -> gone(this));
                else if (GuestSmsPayload.isValidSendName(path))
                    handler.post(() -> send(path));
            }
        };
        watch.startWatching();
        watched = key();
    }

    private void gone(FileObserver of) {
        if (watch == of) unwatch();
    }

    private void unwatch() {
        if (watch != null) watch.stopWatching();
        watch = null;
        watched = null;
    }

    private Object key() {
        try {
            return Files.readAttributes(dir.toPath(), BasicFileAttributes.class).fileKey();
        } catch (IOException e) {
            return null;
        }
    }

    private void send(String name) {
        File from = new File(dir, name);
        if (!from.isFile()) return;
        pruneAnswers();
        boolean isAllowed = active(context);
        if (!isAllowed) {
            from.delete();
            answerStatus(dir, name, ".cancelled");
            scheduleShutdown(context, dir);
            return;
        }
        if (Files.isSymbolicLink(from.toPath()) || from.length() > GuestSmsPayload.MAX_BYTES) {
            from.delete();
            answer(dir, name, false);
            return;
        }
        long createdWallMs = GuestSmsPayload.requestCreatedMs(name, from.lastModified());
        long nowWallMs = System.currentTimeMillis();
        long nowElapsedMs = SystemClock.elapsedRealtime();
        long deadlineMs = GuestSmsPayload.confirmationDeadlineElapsedMs(
                nowElapsedMs, nowWallMs, createdWallMs);
        byte[] raw;
        try {
            raw = Files.readAllBytes(from.toPath());
        } catch (IOException e) {
            from.delete();
            answer(dir, name, false);
            return;
        }
        // Delete before handing to Android so a crash can never send the same SMS twice.
        if (!from.delete()) {
            Log.w(TAG, "SMS bridge could not remove request before sending");
            answer(dir, name, false);
            return;
        }
        if (GuestSmsPayload.isExpired(nowElapsedMs, deadlineMs)) {
            Log.w(TAG, "SMS bridge rejected expired request");
            answerStatus(dir, name, ".cancelled");
            return;
        }
        GuestSmsPayload payload = GuestSmsPayload.parse(raw);
        if (payload == null) {
            Log.w(TAG, "SMS bridge rejected invalid request");
            answer(dir, name, false);
            return;
        }
        if (!CONFIRMING.compareAndSet(false, true)) {
            Log.w(TAG, "SMS bridge refused concurrent confirmation request");
            answerStatus(dir, name, ".failed");
            return;
        }
        synchronized (GuestSms.class) {
            if (retired || instance != this || !active(context)) {
                CONFIRMING.set(false);
                answerStatus(dir, name, ".cancelled");
                return;
            }
            awaitingName = name;
        }
        ui.post(() -> promptAndSend(name, payload, deadlineMs));
    }

    private void promptAndSend(String name, GuestSmsPayload payload, long deadlineMs) {
        boolean stillActive = active(context);
        long remainingMs = deadlineMs - SystemClock.elapsedRealtime();
        MainActivity panel = MainActivity.shown();
        boolean panelReady = panel != null && panel.onScreen()
                && !panel.isFinishing() && !panel.isDestroyed();
        boolean shouldShutdown = false;
        synchronized (GuestSms.class) {
            if (retired || instance != this || !name.equals(awaitingName)) {
                return;
            }
            awaitingName = null;
            if (!stillActive || remainingMs <= 0 || !panelReady) {
                CONFIRMING.set(false);
                handler.post(() -> answerStatus(dir, name, ".cancelled"));
                shouldShutdown = !stillActive;
            }
        }
        if (!stillActive || remainingMs <= 0 || !panelReady) {
            if (shouldShutdown) scheduleShutdown(context, dir);
            return;
        }
        ActiveConfirmation confirm = new ActiveConfirmation(this, panel, name, deadlineMs);
        activeConfirm = confirm;
        confirm.expire = () -> confirm.finish(false, ".cancelled");
        String message = panel.getString(R.string.sms_bridge_confirm_body, payload.recipient, payload.body);
        try {
            Dialogs.Modal dialog = Dialogs.builder(panel)
                    .setTitle(R.string.sms_bridge_confirm_title)
                    .setMessage(message)
                    .setPositiveButton(R.string.sms_bridge_confirm_send, (d, which) -> {
                        boolean stillValid = activeConfirm == confirm
                                && !GuestSmsPayload.isExpired(SystemClock.elapsedRealtime(), deadlineMs)
                                && active(context)
                                && panel.onScreen() && !panel.isFinishing() && !panel.isDestroyed();
                        if (!stillValid) {
                            confirm.finish(false, ".cancelled");
                            return;
                        }
                        if (confirm.finish(true, null)) {
                            synchronized (GuestSms.class) {
                                if (!retired && instance == this) {
                                    handler.post(() -> dispatchSms(name, payload, deadlineMs));
                                } else if (!hasStatusReply(dir, name)) {
                                    answerStatus(dir, name, ".cancelled");
                                }
                            }
                        }
                    })
                    .setNegativeButton(android.R.string.cancel, (d, which) -> confirm.finish(false, ".cancelled"))
                    .setOnCancelListener(d -> confirm.finish(false, ".cancelled"))
                    .create();
            confirm.dialog = dialog;
            dialog.setOnDismissListener(d -> confirm.finish(false, ".cancelled"));
            ui.postDelayed(confirm.expire, remainingMs);
            dialog.show();
        } catch (RuntimeException e) {
            Log.w(TAG, "SMS bridge confirmation dialog failed: " + e.getClass().getSimpleName());
            confirm.finish(false, ".failed");
        }
    }

    private void dispatchSms(String name, GuestSmsPayload payload, long deadlineMs) {
        if (!active(context)) {
            answerStatus(dir, name, ".cancelled");
            scheduleShutdown(context, dir);
            return;
        }
        if (GuestSmsPayload.isExpired(SystemClock.elapsedRealtime(), deadlineMs)) {
            answerStatus(dir, name, ".cancelled");
            return;
        }
        SmsManager sms = smsManager(context);
        if (sms == null) {
            Log.w(TAG, "SMS bridge has no SmsManager");
            answer(dir, name, false);
            return;
        }
        try {
            ArrayList<String> parts = sms.divideMessage(payload.body);
            if (parts == null || parts.isEmpty()) {
                answer(dir, name, false);
                return;
            }
            IN_FLIGHT.put(name, new Pending(parts.size()));
            if (parts.size() == 1) {
                sms.sendTextMessage(payload.recipient, null, parts.get(0),
                        sentIntent(context, name), null);
            } else {
                ArrayList<PendingIntent> intents = new ArrayList<>(parts.size());
                for (int i = 0; i < parts.size(); i++) intents.add(sentIntent(context, name));
                sms.sendMultipartTextMessage(payload.recipient, null, parts, intents, null);
            }
            // Mark dispatch as started so Messages does not report definite failure if the carrier callback is slow.
            answerStatus(dir, name, ".dispatched");
        } catch (RuntimeException e) {
            IN_FLIGHT.remove(name);
            Log.w(TAG, "SMS bridge failed to send: " + e.getClass().getSimpleName());
            answer(dir, name, false);
        }
    }

    @SuppressWarnings("deprecation")  // SmsManager.getDefault/getSmsManagerForSubscriptionId on API < 31
    private static SmsManager smsManager(Context c) {
        int subId = SubscriptionManager.getDefaultSmsSubscriptionId();
        if (Build.VERSION.SDK_INT >= 31) {
            SmsManager base = c.getSystemService(SmsManager.class);
            if (base == null) return null;
            return SubscriptionManager.isValidSubscriptionId(subId)
                    ? base.createForSubscriptionId(subId) : base;
        }
        return SubscriptionManager.isValidSubscriptionId(subId)
                ? SmsManager.getSmsManagerForSubscriptionId(subId)
                : SmsManager.getDefault();
    }

    private static PendingIntent sentIntent(Context c, String name) {
        Intent i = new Intent(c, SentReceiver.class)
                .setAction(ACTION_SENT)
                .putExtra(EXTRA_NAME, name);
        return PendingIntent.getBroadcast(c, NEXT_REQ.getAndIncrement(), i,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_ONE_SHOT);
    }

    private void pruneAnswers() {
        File[] files = dir.listFiles();
        if (files == null) return;
        long now = System.currentTimeMillis();
        for (File f : files) {
            String n = f.getName();
            if (f.isFile() && GuestSmsPayload.isStatusReplyName(n)
                    && now - f.lastModified() > ANSWER_MS) {
                f.delete();
            }
        }
    }

    private static void answer(File dir, String name, boolean sent) {
        answerStatus(dir, name, sent ? ".sent" : ".failed");
    }

    private static void answerStatus(File dir, String name, String suffix) {
        try {
            new File(dir, name + suffix).createNewFile();
        } catch (IOException e) {
            Log.w(TAG, "cannot answer SMS bridge: " + e);
        }
    }
}

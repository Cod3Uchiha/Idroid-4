// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.PackageInfo;
import android.content.pm.PackageInstaller;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArraySet;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Manages downloading, verifying, staging, and committing an in-app APK update over this
 * app using Android's PackageInstaller confirmation UI. Runs download and verification in a
 * dataSync foreground service so the transfer survives backgrounding.
 */
public final class UpdateService extends Service {
    static final String ACTION_START = "dev.idroid.panel.update.START";
    static final String ACTION_CANCEL = "dev.idroid.panel.update.CANCEL";
    static final String ACTION_DELETE = "dev.idroid.panel.update.DELETE";
    static final String CHANNEL = "updates";
    static final int NOTIFICATION_ID = 5;
    static final int REOPEN_NOTIFICATION_ID = 6;

    private static final String PREFS = "update";
    private static final String KEY_VERSION = "staged_version";
    private static final String KEY_BETA = "staged_beta";
    private static final String KEY_DOWNLOAD = "staged_download";
    private static final String KEY_PAGE = "staged_page";
    private static final String KEY_NOTES = "staged_notes";
    private static final String KEY_SIZE = "staged_size";
    private static final String KEY_SHA256 = "staged_sha256";
    private static final String KEY_VERIFIED = "staged_verified";
    private static final String KEY_SESSION_ID = "installer_session_id";
    private static final String API = "https://api.github.com/repos/" + UpdateSite.REPO + "/releases/";

    private static final Handler main = new Handler(Looper.getMainLooper());
    private static final CopyOnWriteArraySet<Listener> listeners = new CopyOnWriteArraySet<>();

    private static volatile UpdateInstaller.State state = UpdateInstaller.State.IDLE;
    private static volatile UpdateCheck.Release activeRelease;
    private static volatile long downloadedBytes;
    private static volatile long totalBytes;
    private static volatile String errorMessage;
    private static volatile boolean errorCanOpenPage;
    private static volatile boolean errorRetryInstalls;
    private static volatile boolean stateLoaded;
    private static volatile AtomicBoolean cancelFlag;
    private static volatile Thread worker;
    private static volatile int activeSessionId = -1;

    interface Listener {
        void onUpdateStateChanged();
    }

    static final class Snapshot {
        final UpdateInstaller.State state;
        final UpdateCheck.Release release;
        final long done;
        final long total;
        final String error;
        final boolean canOpenPage;
        final boolean retryInstalls;

        Snapshot(UpdateInstaller.State state, UpdateCheck.Release release, long done, long total,
                 String error, boolean canOpenPage, boolean retryInstalls) {
            this.state = state;
            this.release = release;
            this.done = done;
            this.total = total;
            this.error = error;
            this.canOpenPage = canOpenPage;
            this.retryInstalls = retryInstalls;
        }
    }

    static void addListener(Listener l) {
        listeners.add(l);
    }

    static void removeListener(Listener l) {
        listeners.remove(l);
    }

    private static void notifyListeners() {
        main.post(() -> {
            for (Listener l : listeners) {
                l.onUpdateStateChanged();
            }
        });
    }

    private static SharedPreferences prefs(Context c) {
        return c.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    static File updateDir(Context c) {
        return new File(c.getApplicationContext().getCacheDir(), "updates");
    }

    static File apkFile(Context c) {
        return new File(updateDir(c), UpdateApk.APK_FILE);
    }

    static File partFile(Context c) {
        return new File(updateDir(c), UpdateApk.PART_FILE);
    }

    static boolean hasAnyFiles(Context c) {
        return apkFile(c).isFile() || partFile(c).isFile();
    }

    static boolean hasVerifiedApk(Context c) {
        ensureLoaded(c);
        return activeRelease != null
                && prefs(c).getBoolean(KEY_VERIFIED, false)
                && apkFile(c).isFile();
    }

    static Snapshot snapshot(Context c) {
        ensureLoaded(c);
        return new Snapshot(state, activeRelease, downloadedBytes, totalBytes,
                errorMessage, errorCanOpenPage, errorRetryInstalls);
    }

    static synchronized void ensureLoaded(Context c) {
        if (stateLoaded) return;
        stateLoaded = true;
        SharedPreferences p = prefs(c);
        activeSessionId = p.getInt(KEY_SESSION_ID, -1);
        String ver = p.getString(KEY_VERSION, null);
        String download = p.getString(KEY_DOWNLOAD, null);
        String page = p.getString(KEY_PAGE, null);
        if (ver == null || download == null || page == null) {
            return;
        }
        boolean beta = p.getBoolean(KEY_BETA, false);
        long size = p.getLong(KEY_SIZE, 0L);
        String sha = p.getString(KEY_SHA256, null);
        String notes = p.getString(KEY_NOTES, "");
        String current = UpdateCheck.currentVersion(c);
        // Drop stale staged downloads if the user is already on this version or newer.
        if (UpdateVersion.compareBuild(ver, current) <= 0 || (!beta && !UpdateCheck.beta(c) && ver.contains("-"))) {
            clearFilesAndPrefs(c);
            return;
        }
        activeRelease = new UpdateCheck.Release(ver, "iDroid " + ver, notes, download, page, beta, size, sha);
        File apk = apkFile(c);
        if (p.getBoolean(KEY_VERIFIED, false) && apk.isFile()) {
            downloadedBytes = apk.length();
            totalBytes = size > 0 ? size : apk.length();
            state = UpdateInstaller.State.READY;
        } else {
            File part = partFile(c);
            downloadedBytes = part.isFile() ? part.length() : 0L;
            totalBytes = size;
            state = UpdateInstaller.State.IDLE;
        }
    }

    /** Starts or resumes downloading the given release in the foreground service. */
    static void startDownload(Context c, UpdateCheck.Release r) {
        if (r == null || r.download == null || !r.download.toLowerCase(Locale.ROOT).endsWith(".apk")) return;
        ensureLoaded(c);
        if (UpdateInstaller.isModalBusy(state) || state == UpdateInstaller.State.PENDING_USER_ACTION) return;
        Context app = c.getApplicationContext();
        UpdateCheck.Release prev = activeRelease;
        boolean sameRelease = prev != null && prev.version.equals(r.version) && prev.beta == r.beta
                && r.download.equals(prev.download);
        if (!sameRelease) {
            // Different version: clear old APK and partial file first.
            UpdateApk.deleteQuietly(apkFile(app));
            UpdateApk.deleteQuietly(partFile(app));
            downloadedBytes = 0L;
            totalBytes = Math.max(0L, r.size);
        }
        activeRelease = r;
        persistRelease(app, r, false);
        state = UpdateInstaller.State.RESOLVING;
        errorMessage = null;
        errorCanOpenPage = false;
        errorRetryInstalls = false;
        notifyListeners();
        Intent i = new Intent(app, UpdateService.class).setAction(ACTION_START);
        try {
            app.startService(i);
        } catch (RuntimeException e) {
            Log.w("iDroid", "update service start failed", e);
            fail(app, app.getString(R.string.update_failed_download, reason(e)), true, false);
        }
    }

    static void cancelDownload(Context c) {
        ensureLoaded(c);
        if (!UpdateInstaller.canCancel(state)) return;
        AtomicBoolean flag = cancelFlag;
        if (flag != null) flag.set(true);
        try {
            c.getApplicationContext().startService(new Intent(c, UpdateService.class).setAction(ACTION_CANCEL));
        } catch (RuntimeException ignored) { }
    }

    static void deleteDownload(Context c) {
        ensureLoaded(c);
        if (UpdateInstaller.isModalBusy(state) || state == UpdateInstaller.State.PENDING_USER_ACTION) return;
        AtomicBoolean flag = cancelFlag;
        if (flag != null) flag.set(true);
        clearFilesAndPrefs(c);
        state = UpdateInstaller.State.IDLE;
        activeRelease = null;
        downloadedBytes = 0L;
        totalBytes = 0L;
        errorMessage = null;
        errorCanOpenPage = false;
        errorRetryInstalls = false;
        cancelNotification(c, NOTIFICATION_ID);
        notifyListeners();
    }

    /** Called when beta builds are switched off: drops any in-flight or staged beta update. */
    static void clearIfBeta(Context c) {
        ensureLoaded(c);
        UpdateCheck.Release r = activeRelease;
        if (r != null && r.beta) {
            deleteDownload(c);
        }
    }

    static void setAwaitingPermission(Context c) {
        ensureLoaded(c);
        if (state == UpdateInstaller.State.READY || state == UpdateInstaller.State.FAILED) {
            state = UpdateInstaller.State.AWAITING_PERMISSION;
            errorMessage = null;
            notifyListeners();
        }
    }

    static void markPermissionDenied(Context c) {
        ensureLoaded(c);
        if (state == UpdateInstaller.State.AWAITING_PERMISSION) {
            state = hasVerifiedApk(c) ? UpdateInstaller.State.READY : UpdateInstaller.State.IDLE;
            errorMessage = c.getString(R.string.update_permission_denied);
            notifyListeners();
        }
    }

    /**
     * Revalidates the staged APK, cleanly shuts down any running guest system, creates a
     * PackageInstaller session, and commits it for Android's confirmation UI.
     */
    static void beginInstall(Context c) {
        ensureLoaded(c);
        if (!hasVerifiedApk(c)) {
            fail(c, c.getString(R.string.update_failed_invalid), true, false);
            return;
        }
        if (UpdateInstaller.isModalBusy(state) || state == UpdateInstaller.State.PENDING_USER_ACTION) {
            return;
        }
        final Context app = c.getApplicationContext();
        final UpdateCheck.Release r = activeRelease;
        state = UpdateInstaller.State.PREPARING_SHUTDOWN;
        errorMessage = null;
        errorCanOpenPage = false;
        errorRetryInstalls = false;
        notifyListeners();

        new Thread(() -> {
            // Revalidate SHA-256 and signing certificates right before shutting down any guest.
            String verifyError = revalidateStagedApk(app, r);
            if (verifyError != null) {
                UpdateApk.deleteQuietly(apkFile(app));
                prefs(app).edit().putBoolean(KEY_VERIFIED, false).apply();
                fail(app, verifyError, true, false);
                return;
            }
            // Shut down running guest(s) cleanly without latching Kernel.shuttingDown permanently,
            // so cancelling Android's system confirmation leaves the app able to boot again.
            if (Kernel.running(app) || Kernel.companionRunning(app)) {
                Log.i("iDroid", "update: shutting down running guest before install");
                Kernel.shutdown(app);
            }
            commitSession(app, r);
        }, "update-install").start();
    }

    private static void commitSession(Context app, UpdateCheck.Release r) {
        File apk = apkFile(app);
        PackageInstaller installer = app.getPackageManager().getPackageInstaller();
        PackageInstaller.SessionParams params = new PackageInstaller.SessionParams(
                PackageInstaller.SessionParams.MODE_FULL_INSTALL);
        params.setAppPackageName(app.getPackageName());
        if (apk.length() > 0) params.setSize(apk.length());
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            params.setRequireUserAction(PackageInstaller.SessionParams.USER_ACTION_REQUIRED);
        }

        int sessionId = -1;
        PackageInstaller.Session session = null;
        try {
            sessionId = installer.createSession(params);
            session = installer.openSession(sessionId);
            try (InputStream in = new FileInputStream(apk);
                 OutputStream out = session.openWrite("base.apk", 0, apk.length())) {
                byte[] buf = new byte[64 * 1024];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                }
                session.fsync(out);
            }
            activeSessionId = sessionId;
            prefs(app).edit().putInt(KEY_SESSION_ID, sessionId).apply();
            state = UpdateInstaller.State.COMMITTED;
            notifyListeners();

            Intent callback = new Intent(app, UpdateInstallReceiver.class)
                    .setAction(UpdateInstallReceiver.ACTION_STATUS);
            int piFlags = PendingIntent.FLAG_UPDATE_CURRENT;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                piFlags |= PendingIntent.FLAG_MUTABLE;
            }
            PendingIntent pending = PendingIntent.getBroadcast(app, sessionId, callback, piFlags);
            session.commit(pending.getIntentSender());
            session.close();
            session = null;
        } catch (IOException | RuntimeException e) {
            Log.e("iDroid", "update: failed to commit PackageInstaller session", e);
            if (session != null) {
                try {
                    session.abandon();
                } catch (RuntimeException ignored) { }
                session.close();
            } else if (sessionId != -1) {
                try {
                    installer.abandonSession(sessionId);
                } catch (RuntimeException ignored) { }
            }
            clearSessionId(app);
            fail(app, app.getString(R.string.update_failed_install, reason(e)), true, hasVerifiedApk(app));
        }
    }

    static void onInstallerCallback(Context c, int sessionId, int status, String statusMessage, Intent confirmIntent) {
        ensureLoaded(c);
        Context app = c.getApplicationContext();
        int expected = activeSessionId;
        if (expected != -1 && sessionId != -1 && sessionId != expected) {
            Log.w("iDroid", "update: ignoring stale installer session " + sessionId + " (expected " + expected + ")");
            return;
        }
        UpdateInstaller.State next = UpdateInstaller.onInstallerStatus(
                status,
                PackageInstaller.STATUS_PENDING_USER_ACTION,
                PackageInstaller.STATUS_SUCCESS);
        if (next == null) {
            // Unknown or OEM-specific intermediate callback: leave current state intact.
            Log.w("iDroid", "update: ignoring unknown installer status " + status);
            return;
        }
        if (next == UpdateInstaller.State.PENDING_USER_ACTION) {
            state = UpdateInstaller.State.PENDING_USER_ACTION;
            notifyListeners();
            if (confirmIntent != null) {
                confirmIntent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    app.startActivity(confirmIntent);
                } catch (RuntimeException e) {
                    Log.e("iDroid", "update: failed to launch system installer UI", e);
                    clearSessionId(app);
                    fail(app, app.getString(R.string.update_failed_install, reason(e)), true, hasVerifiedApk(app));
                }
            } else {
                clearSessionId(app);
                fail(app, app.getString(R.string.update_failed_install, "missing confirmation intent"),
                        true, hasVerifiedApk(app));
            }
            return;
        }
        clearSessionId(app);
        if (next == UpdateInstaller.State.SUCCEEDED) {
            state = UpdateInstaller.State.SUCCEEDED;
            errorMessage = null;
            clearFilesAndPrefs(app);
            cancelNotification(app, NOTIFICATION_ID);
            notifyListeners();
            Intent launch = app.getPackageManager().getLaunchIntentForPackage(app.getPackageName());
            if (launch != null) {
                launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
                try {
                    app.startActivity(launch);
                } catch (RuntimeException ignored) { }
            }
            return;
        }
        String msg = installFailureMessage(app, status, statusMessage);
        // Keep the verified APK so the user can retry after abort/timeout without re-downloading.
        boolean retryInstalls = hasVerifiedApk(app)
                && (status == PackageInstaller.STATUS_FAILURE_ABORTED
                || status == PackageInstaller.STATUS_FAILURE_TIMEOUT
                || status == PackageInstaller.STATUS_FAILURE);
        fail(app, msg, true, retryInstalls);
    }

    static void onPackageReplaced(Context c) {
        Context app = c.getApplicationContext();
        clearFilesAndPrefs(app);
        clearSessionId(app);
        activeRelease = null;
        state = UpdateInstaller.State.IDLE;
        cancelNotification(app, NOTIFICATION_ID);
        postReopenNotification(app);
    }

    private static String installFailureMessage(Context app, int status, String detail) {
        switch (status) {
            case PackageInstaller.STATUS_FAILURE_ABORTED:
                return app.getString(R.string.update_failed_aborted);
            case PackageInstaller.STATUS_FAILURE_STORAGE:
                return app.getString(R.string.update_failed_storage);
            case PackageInstaller.STATUS_FAILURE_BLOCKED:
                return app.getString(R.string.update_failed_blocked);
            case PackageInstaller.STATUS_FAILURE_CONFLICT:
                return app.getString(R.string.update_failed_conflict);
            case PackageInstaller.STATUS_FAILURE_INCOMPATIBLE:
                return app.getString(R.string.update_failed_different_signer);
            case PackageInstaller.STATUS_FAILURE_INVALID:
                return app.getString(R.string.update_failed_invalid);
            case PackageInstaller.STATUS_FAILURE_TIMEOUT:
                return app.getString(R.string.update_failed_timeout);
            default:
                return app.getString(R.string.update_failed_install,
                        detail != null && !detail.trim().isEmpty() ? detail.trim() : ("code " + status));
        }
    }

    private static void clearSessionId(Context c) {
        activeSessionId = -1;
        prefs(c).edit().remove(KEY_SESSION_ID).apply();
    }

    private static void persistRelease(Context c, UpdateCheck.Release r, boolean verified) {
        prefs(c).edit()
                .putString(KEY_VERSION, r.version)
                .putBoolean(KEY_BETA, r.beta)
                .putString(KEY_DOWNLOAD, r.download)
                .putString(KEY_PAGE, r.page)
                .putString(KEY_NOTES, r.notes == null ? "" : r.notes)
                .putLong(KEY_SIZE, Math.max(0L, r.size))
                .putString(KEY_SHA256, r.sha256)
                .putBoolean(KEY_VERIFIED, verified)
                .apply();
    }

    private static void clearFilesAndPrefs(Context c) {
        UpdateApk.deleteQuietly(apkFile(c));
        UpdateApk.deleteQuietly(partFile(c));
        prefs(c).edit()
                .remove(KEY_VERSION)
                .remove(KEY_BETA)
                .remove(KEY_DOWNLOAD)
                .remove(KEY_PAGE)
                .remove(KEY_NOTES)
                .remove(KEY_SIZE)
                .remove(KEY_SHA256)
                .remove(KEY_VERIFIED)
                .apply();
    }

    private static void fail(Context c, String message, boolean canOpenPage, boolean retryInstalls) {
        state = UpdateInstaller.State.FAILED;
        errorMessage = message;
        errorCanOpenPage = canOpenPage;
        errorRetryInstalls = retryInstalls;
        cancelNotification(c, NOTIFICATION_ID);
        notifyListeners();
    }

    @Override
    protected void attachBaseContext(Context base) {
        super.attachBaseContext(AppLanguage.wrap(base));
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        ensureLoaded(this);
        if (ACTION_CANCEL.equals(action)) {
            if (cancelFlag != null) cancelFlag.set(true);
            if (worker == null || !worker.isAlive()) {
                if (state != UpdateInstaller.State.READY) {
                    state = UpdateInstaller.State.IDLE;
                    notifyListeners();
                }
                stopSelf();
            }
            return START_NOT_STICKY;
        }
        if (ACTION_DELETE.equals(action)) {
            deleteDownload(this);
            stopSelf();
            return START_NOT_STICKY;
        }
        final UpdateCheck.Release r = activeRelease;
        if (r == null) {
            stopSelf();
            return START_NOT_STICKY;
        }
        if (worker != null && worker.isAlive()) {
            return START_NOT_STICKY;
        }
        startForegroundSafely();
        final AtomicBoolean cancelled = new AtomicBoolean(false);
        cancelFlag = cancelled;
        state = UpdateInstaller.State.RESOLVING;
        errorMessage = null;
        notifyListeners();

        final Context app = getApplicationContext();
        worker = new Thread(() -> runDownload(app, r, cancelled), "update-download");
        worker.start();
        return START_NOT_STICKY;
    }

    private void runDownload(Context app, UpdateCheck.Release r, AtomicBoolean cancelled) {
        try {
            String sha = UpdateApk.parseSha256(r.sha256);
            long size = r.size;
            if (sha == null) {
                updateNotification(app, r.version, -1, true);
                String[] resolved = resolveChecksumAndSize(app, r);
                if (resolved != null) {
                    sha = resolved[0];
                    if (size <= 0 && resolved[1] != null) {
                        try {
                            size = Long.parseLong(resolved[1]);
                        } catch (NumberFormatException ignored) { }
                    }
                }
            }
            if (cancelled.get()) {
                handleCancelled(app);
                return;
            }
            if (sha == null) {
                fail(app, app.getString(R.string.update_failed_no_checksum), true, false);
                return;
            }
            UpdateCheck.Release enriched = new UpdateCheck.Release(
                    r.version, r.name, r.notes, r.download, r.page, r.beta, size, sha);
            activeRelease = enriched;
            persistRelease(app, enriched, false);

            state = UpdateInstaller.State.DOWNLOADING;
            totalBytes = Math.max(0L, size);
            notifyListeners();

            final long[] lastNotify = {0L};
            final int[] lastPct = {-2};
            String ua = "iDroid/" + UpdateCheck.currentVersion(app);
            UpdateApk.download(
                    enriched.download,
                    apkFile(app),
                    partFile(app),
                    size,
                    sha,
                    ua,
                    (done, total) -> {
                        downloadedBytes = done;
                        if (total > 0) totalBytes = total;
                        long now = android.os.SystemClock.uptimeMillis();
                        int pct = total > 0 ? (int) Math.min(100L, (done * 100L) / total) : -1;
                        if (pct != lastPct[0] || now - lastNotify[0] >= 250) {
                            lastPct[0] = pct;
                            lastNotify[0] = now;
                            notifyListeners();
                            updateNotification(app, enriched.version, pct, false);
                        }
                    },
                    cancelled::get);

            state = UpdateInstaller.State.VERIFYING;
            updateNotification(app, enriched.version, -1, true);
            notifyListeners();

            String compatErr = revalidateStagedApk(app, enriched);
            if (compatErr != null) {
                UpdateApk.deleteQuietly(apkFile(app));
                prefs(app).edit().putBoolean(KEY_VERIFIED, false).apply();
                fail(app, compatErr, true, false);
                return;
            }

            persistRelease(app, enriched, true);
            File apk = apkFile(app);
            downloadedBytes = apk.length();
            totalBytes = apk.length();
            state = UpdateInstaller.State.READY;
            errorMessage = null;
            postReadyNotification(app, enriched.version);
            notifyListeners();
        } catch (UpdateApk.CancelledException e) {
            handleCancelled(app);
        } catch (UpdateApk.ChecksumMismatchException e) {
            Log.w("iDroid", "update: checksum mismatch", e);
            fail(app, app.getString(R.string.update_failed_checksum), true, false);
        } catch (IOException | RuntimeException e) {
            if (cancelled.get()) {
                handleCancelled(app);
            } else {
                Log.w("iDroid", "update: download failed", e);
                fail(app, app.getString(R.string.update_failed_download, reason(e)), true, false);
            }
        } finally {
            worker = null;
            cancelFlag = null;
            boolean keepReady = state == UpdateInstaller.State.READY && canNotify(app);
            stopForeground(keepReady ? STOP_FOREGROUND_DETACH : STOP_FOREGROUND_REMOVE);
            if (!keepReady) {
                cancelNotification(app, NOTIFICATION_ID);
            }
            stopSelf();
        }
    }

    private static void handleCancelled(Context app) {
        state = UpdateInstaller.State.IDLE;
        errorMessage = null;
        cancelNotification(app, NOTIFICATION_ID);
        notifyListeners();
    }

    /**
     * Resolves expected SHA-256 and optional byte size without wasting GitHub API quota:
     * tries the sidecar .sha256 file on github.com first, then falls back to one API call.
     */
    private static String[] resolveChecksumAndSize(Context app, UpdateCheck.Release r) {
        String ua = "iDroid/" + UpdateCheck.currentVersion(app);
        try {
            String text = UpdateApk.fetchText(r.download + ".sha256", ua, UpdateApk.MAX_SHA256_BYTES);
            String sha = UpdateApk.parseSha256(text);
            if (sha != null) {
                return new String[]{sha, null};
            }
        } catch (IOException e) {
            Log.w("iDroid", "update: sidecar checksum unavailable (" + e + "); trying API");
        }
        String tag = UpdateSite.tagOf(r.page);
        if (tag == null) return null;
        String endpoint = r.beta ? ("tags/" + UpdateSite.BETA_TAG) : ("tags/" + tag);
        try {
            HttpURLConnection h = (HttpURLConnection) new URL(API + endpoint).openConnection();
            h.setConnectTimeout(10_000);
            h.setReadTimeout(15_000);
            h.setRequestProperty("Accept", "application/vnd.github+json");
            h.setRequestProperty("User-Agent", ua);
            try {
                if (h.getResponseCode() != 200) return null;
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] buf = new byte[4096];
                int total = 0;
                try (InputStream in = h.getInputStream()) {
                    for (int n; (n = in.read(buf)) != -1; ) {
                        if (n > UpdateVersion.MAX_RESPONSE_BYTES - total) return null;
                        out.write(buf, 0, n);
                        total += n;
                    }
                }
                JSONObject j = new JSONObject(new String(out.toByteArray(), StandardCharsets.UTF_8));
                JSONArray assets = j.optJSONArray("assets");
                for (int i = 0; assets != null && i < assets.length(); i++) {
                    JSONObject a = assets.getJSONObject(i);
                    String name = a.optString("name", "");
                    if (!name.toLowerCase(Locale.ROOT).endsWith(".apk")) continue;
                    String sha = UpdateApk.parseSha256(a.optString("digest", null));
                    long sz = a.optLong("size", 0L);
                    if (sha != null) {
                        return new String[]{sha, sz > 0 ? String.valueOf(sz) : null};
                    }
                }
            } finally {
                h.disconnect();
            }
        } catch (Exception e) {
            Log.w("iDroid", "update: API digest lookup failed", e);
        }
        return null;
    }

    /** Verifies SHA-256, package name, version, increasing versionCode, and matching signers. */
    private static String revalidateStagedApk(Context app, UpdateCheck.Release r) {
        File apk = apkFile(app);
        if (!apk.isFile()) return app.getString(R.string.update_failed_invalid);
        String expectedSha = UpdateApk.parseSha256(r == null ? null : r.sha256);
        if (expectedSha == null) return app.getString(R.string.update_failed_no_checksum);
        try {
            if (r.size > 0 && apk.length() != r.size) {
                return app.getString(R.string.update_failed_checksum);
            }
            String actualSha = UpdateApk.sha256File(apk, null);
            if (!expectedSha.equals(actualSha)) {
                return app.getString(R.string.update_failed_checksum);
            }
        } catch (IOException e) {
            return app.getString(R.string.update_failed_invalid);
        }

        PackageManager pm = app.getPackageManager();
        int sigFlags = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
                ? PackageManager.GET_SIGNING_CERTIFICATES
                : deprecatedGetSignaturesFlag();
        PackageInfo installed;
        try {
            installed = pm.getPackageInfo(app.getPackageName(), sigFlags);
        } catch (PackageManager.NameNotFoundException e) {
            return app.getString(R.string.update_failed_missing_signer);
        }
        PackageInfo archive = pm.getPackageArchiveInfo(apk.getAbsolutePath(), sigFlags);
        if (archive == null) {
            return app.getString(R.string.update_failed_invalid);
        }
        String[] instSigners = signerFingerprints(installed);
        String[] apkSigners = signerFingerprints(archive);
        UpdateApk.CompatError err = UpdateApk.verifyCompatibility(
                installed.packageName,
                versionCode(installed),
                instSigners,
                archive.packageName,
                archive.versionName,
                versionCode(archive),
                r.version,
                apkSigners);
        if (err == null) return null;
        switch (err) {
            case WRONG_PACKAGE:
                return app.getString(R.string.update_failed_wrong_package);
            case WRONG_VERSION:
                return app.getString(R.string.update_failed_wrong_version, r.version);
            case NOT_NEWER:
                return app.getString(R.string.update_failed_not_newer);
            case MISSING_SIGNER:
                return app.getString(R.string.update_failed_missing_signer);
            case DIFFERENT_SIGNER:
                return app.getString(R.string.update_failed_different_signer);
            default:
                return app.getString(R.string.update_failed_invalid);
        }
    }

    @SuppressWarnings("deprecation")
    private static int deprecatedGetSignaturesFlag() {
        return PackageManager.GET_SIGNATURES;
    }

    @SuppressWarnings("deprecation")
    private static long versionCode(PackageInfo info) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            return info.getLongVersionCode();
        }
        return info.versionCode;
    }

    @SuppressWarnings("deprecation")
    private static String[] signerFingerprints(PackageInfo info) {
        Signature[] sigs = null;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            SigningInfo si = info.signingInfo;
            if (si != null) {
                sigs = si.getApkContentsSigners();
            }
        } else {
            sigs = info.signatures;
        }
        if (sigs == null || sigs.length == 0) return new String[0];
        byte[][] certs = new byte[sigs.length][];
        for (int i = 0; i < sigs.length; i++) {
            certs[i] = sigs[i] == null ? null : sigs[i].toByteArray();
        }
        return UpdateApk.signerFingerprints(certs);
    }

    private void startForegroundSafely() {
        ensureChannel(this);
        String ver = activeRelease == null ? "" : activeRelease.version;
        Notification n = buildProgressNotification(this, ver, -1, true);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIFICATION_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            } else {
                startForeground(NOTIFICATION_ID, n);
            }
        } catch (RuntimeException e) {
            Log.w("iDroid", "update download: not allowed into foreground", e);
        }
    }

    private static void ensureChannel(Context c) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        nm.createNotificationChannel(new NotificationChannel(
                CHANNEL, c.getString(R.string.update_channel), NotificationManager.IMPORTANCE_LOW));
    }

    private static boolean canNotify(Context c) {
        return Build.VERSION.SDK_INT < 33
                || c.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED;
    }

    private static void updateNotification(Context c, String version, int pct, boolean verifying) {
        if (!canNotify(c)) return;
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        ensureChannel(c);
        nm.notify(NOTIFICATION_ID, buildProgressNotification(c, version, pct, verifying));
    }

    private static Notification buildProgressNotification(Context c, String version, int pct, boolean verifying) {
        PendingIntent open = PendingIntent.getActivity(
                c, 10,
                new Intent(c, UpdateActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        PendingIntent cancel = PendingIntent.getService(
                c, 11,
                new Intent(c, UpdateService.class).setAction(ACTION_CANCEL),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        String title = c.getString(verifying ? R.string.update_notif_verifying : R.string.update_notif_downloading, version);
        Notification.Builder b = new Notification.Builder(c, CHANNEL)
                .setSmallIcon(R.drawable.ic_launcher_monochrome)
                .setContentTitle(title)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setContentIntent(open)
                .addAction(new Notification.Action.Builder(null, c.getString(R.string.update_cancel), cancel).build());
        if (verifying || pct < 0) {
            b.setProgress(0, 0, true);
        } else {
            b.setProgress(100, pct, false);
        }
        return b.build();
    }

    private static void postReadyNotification(Context c, String version) {
        if (!canNotify(c)) return;
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        ensureChannel(c);
        PendingIntent open = PendingIntent.getActivity(
                c, 12,
                new Intent(c, UpdateActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP),
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(c, CHANNEL)
                .setSmallIcon(R.drawable.ic_launcher_monochrome)
                .setContentTitle(c.getString(R.string.update_notif_ready, version))
                .setContentText(c.getString(R.string.update_notif_ready_body))
                .setAutoCancel(true)
                .setContentIntent(open)
                .build();
        nm.notify(NOTIFICATION_ID, n);
    }

    private static void postReopenNotification(Context c) {
        if (!canNotify(c)) return;
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm == null) return;
        ensureChannel(c);
        Intent launch = c.getPackageManager().getLaunchIntentForPackage(c.getPackageName());
        if (launch == null) return;
        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent open = PendingIntent.getActivity(
                c, 13, launch, PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        Notification n = new Notification.Builder(c, CHANNEL)
                .setSmallIcon(R.drawable.ic_launcher_monochrome)
                .setContentTitle(c.getString(R.string.update_notif_updated, UpdateCheck.currentVersion(c)))
                .setContentText(c.getString(R.string.update_notif_updated_body))
                .setAutoCancel(true)
                .setContentIntent(open)
                .build();
        nm.notify(REOPEN_NOTIFICATION_ID, n);
    }

    private static void cancelNotification(Context c, int id) {
        NotificationManager nm = c.getSystemService(NotificationManager.class);
        if (nm != null) nm.cancel(id);
    }

    private static String reason(Exception e) {
        return e.getMessage() != null && !e.getMessage().isEmpty()
                ? e.getMessage()
                : e.getClass().getSimpleName();
    }
}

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
import android.net.LocalServerSocket;
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.net.Uri;
import android.os.Process;
import android.os.SystemClock;
import android.provider.ContactsContract;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.util.Base64;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;
import org.json.JSONTokener;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Optional one-way read-only Android -> iOS contacts bridge over a private daemon-only socket.
 *
 * Off by default and stored per guest device. Streams one contact per framed JSON message over
 * {@code contacts.sock} (bridged to {@code /dev/idroid-contacts} inside ikernel for
 * {@code idroid-daemon} / {@code idroid-installd} only). Nothing is written into guest Caches
 * and nothing runs on the guest boot thread. Only aggregate counts are logged — never PII.
 */
final class ContactsSync {
    static final int REQUEST = 44;  // Activity.requestPermissions' code
    private static final String KEY_PREFIX = "android-contacts_";  // per-device "panel" preference
    private static final String TAG = "iDroid";
    static final String SOCKET_NAME = "contacts.sock";
    private static final byte WAKE_CONTACTS = 'K';
    private static final long POKE_MIN_INTERVAL_MS = 10_000L;
    private static final int AVATAR_MAX_SIDE = 768;
    private static final int AVATAR_JPEG_QUALITY = 88;
    static final String STATE_DIR_NAME = "contacts-sync";
    private static final String CONTAINER_FILE = "container.id";
    private static final String MAP_FILE = "map.json";
    private static final String STAMP_FILE = "applied.stamp";
    private static final int STREAM_BATCH_SIZE = ContactsFormatting.STREAM_BATCH_SIZE;
    private static final int MAP_BATCH_SIZE = 200;

    private static final ContactsFormatting.DurableOps DURABLE_OPS = new ContactsFormatting.DurableOps() {
        @Override
        public void chmod0700(File dir) throws IOException {
            try {
                Os.chmod(dir.getPath(), 0700);
            } catch (ErrnoException e) {
                throw new IOException("chmod 0700 failed", e);
            }
        }

        @Override
        public void chmod0600(File file) throws IOException {
            try {
                Os.chmod(file.getPath(), 0600);
            } catch (ErrnoException e) {
                throw new IOException("chmod 0600 failed", e);
            }
        }

        @Override
        public void rename(File from, File to) throws IOException {
            try {
                Os.rename(from.getPath(), to.getPath());
            } catch (ErrnoException e) {
                throw new IOException("rename failed", e);
            }
        }

        @Override
        public void fsyncDir(File dir) throws IOException {
            FileDescriptor fd = null;
            try {
                fd = Os.open(dir.getPath(), OsConstants.O_RDONLY | OsConstants.O_CLOEXEC, 0);
                if (!OsConstants.S_ISDIR(Os.fstat(fd).st_mode)) {
                    throw new IOException("state path is not a directory");
                }
                Os.fsync(fd);
            } catch (ErrnoException e) {
                throw new IOException("dir fsync failed", e);
            } finally {
                if (fd != null) {
                    try { Os.close(fd); } catch (ErrnoException ignored) { }
                }
            }
        }
    };

    private static final class CorruptMapException extends Exception {
        CorruptMapException(String message) { super(message); }
        CorruptMapException(String message, Throwable cause) { super(message, cause); }
    }

    private enum ControlOutcome {
        NEXT,
        DONE,
        DISABLED,
        ABORTED
    }

    private static final class StateSession {
        final Device device;
        final long deleteGen;
        final File containerFile;
        final File mapFile;
        final File stampFile;
        final String containerId;
        final String expectedStamp;
        final Map<String, String[]> map;
        boolean containerPersisted;
        boolean mapPersisted;
        boolean stampInvalidated;

        StateSession(Device device, long deleteGen, File stateDir, String containerId, String expectedStamp,
                     Map<String, String[]> map, boolean containerPersisted, boolean mapPersisted) {
            this.device = device;
            this.deleteGen = deleteGen;
            this.containerFile = new File(stateDir, CONTAINER_FILE);
            this.mapFile = new File(stateDir, MAP_FILE);
            this.stampFile = new File(stateDir, STAMP_FILE);
            this.containerId = containerId;
            this.expectedStamp = expectedStamp;
            this.map = map;
            this.containerPersisted = containerPersisted;
            this.mapPersisted = mapPersisted;
        }
    }

    private static final EnumMap<Device, LocalSocket> LISTENERS = new EnumMap<>(Device.class);
    private static final EnumMap<Device, ExecutorService> WORKERS = new EnumMap<>(Device.class);
    private static final EnumMap<Device, LocalSocket> ACTIVE_CLIENTS = new EnumMap<>(Device.class);
    private static final EnumMap<Device, AtomicLong> GENERATIONS = new EnumMap<>(Device.class);
    private static final EnumMap<Device, AtomicLong> DELETE_GENERATIONS = new EnumMap<>(Device.class);
    private static final EnumMap<Device, Object> STATE_LOCKS = new EnumMap<>(Device.class);
    private static final EnumMap<Device, Long> LAST_POKE_MS = new EnumMap<>(Device.class);
    private static final EnumMap<Device, String> LAST_POKE_STAMP = new EnumMap<>(Device.class);

    private static final ExecutorService POKE_EXECUTOR = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "contacts-poke");
        t.setDaemon(true);
        return t;
    });

    private ContactsSync() { }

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
        return c.checkSelfPermission(Manifest.permission.READ_CONTACTS) == PackageManager.PERMISSION_GRANTED;
    }

    static boolean active(Context c, Device device) {
        return optedIn(c, device) && granted(c);
    }

    private static synchronized AtomicLong generationFor(Device device) {
        AtomicLong gen = GENERATIONS.get(device);
        if (gen == null) {
            gen = new AtomicLong(0);
            GENERATIONS.put(device, gen);
        }
        return gen;
    }

    private static synchronized AtomicLong deleteGenerationFor(Device device) {
        AtomicLong gen = DELETE_GENERATIONS.get(device);
        if (gen == null) {
            gen = new AtomicLong(0);
            DELETE_GENERATIONS.put(device, gen);
        }
        return gen;
    }

    private static synchronized Object stateLockFor(Device device) {
        Object lock = STATE_LOCKS.get(device);
        if (lock == null) {
            lock = new Object();
            STATE_LOCKS.put(device, lock);
        }
        return lock;
    }

    /** Changes the setting for the current device; asks for READ_CONTACTS first if missing. */
    static void toggle(Activity a, boolean on) {
        if (on && !granted(a)) {
            a.requestPermissions(new String[] {Manifest.permission.READ_CONTACTS}, REQUEST);
            return;
        }
        Device device = Device.current(a);
        generationFor(device).incrementAndGet();
        a.getSharedPreferences("panel", Context.MODE_PRIVATE).edit()
                .putBoolean(prefKey(device), on)
                .apply();
        if (on) {
            start(a, device);
            pokeIfNeeded(a, true);
        } else {
            stop(device);
        }
    }

    static synchronized void stop(Device device) {
        generationFor(device).incrementAndGet();
        LocalSocket socket = LISTENERS.remove(device);
        if (socket == null) return;
        try {
            Os.shutdown(socket.getFileDescriptor(), OsConstants.SHUT_RDWR);
        } catch (ErrnoException ignored) { }
    }

    /**
     * Retires the device's listener and workers. When rootRemoved is true, moves contacts-sync and
     * contacts.sock into trash under the per-device state lock so no slow worker can recreate state
     * after deletion; when root survives a failed deletion, ownership records stay intact.
     */
    static boolean deleteState(Device device, File home, File trash, boolean rootRemoved) {
        ExecutorService workers;
        LocalSocket activeClient;
        synchronized (ContactsSync.class) {
            generationFor(device).incrementAndGet();
            deleteGenerationFor(device).incrementAndGet();
            LAST_POKE_MS.remove(device);
            LAST_POKE_STAMP.remove(device);
            LocalSocket listener = LISTENERS.remove(device);
            if (listener != null) {
                try {
                    Os.shutdown(listener.getFileDescriptor(), OsConstants.SHUT_RDWR);
                } catch (ErrnoException ignored) { }
            }
            workers = WORKERS.remove(device);
            activeClient = ACTIVE_CLIENTS.remove(device);
        }
        if (activeClient != null) {
            try {
                Os.shutdown(activeClient.getFileDescriptor(), OsConstants.SHUT_RDWR);
            } catch (ErrnoException ignored) { }
            try {
                activeClient.close();
            } catch (IOException ignored) { }
        }
        if (workers != null) {
            workers.shutdownNow();
            try {
                workers.awaitTermination(5, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }
        boolean moved;
        synchronized (stateLockFor(device)) {
            moved = ContactsFormatting.moveStateToTrash(
                    rootRemoved, home, trash, device.model, STATE_DIR_NAME, SOCKET_NAME);
        }
        if (!moved) Log.w(TAG, "contacts-sync: cannot move state aside");
        return moved;
    }

    static synchronized void start(Context context, Device device) {
        if (context == null || !device.ios()) return;
        Context app = context.getApplicationContext();
        if (!active(app, device)) {
            stop(device);
            return;
        }
        File home = device.home(app);
        File path = new File(home, SOCKET_NAME);
        if (LISTENERS.containsKey(device) && path.exists()) return;
        stop(device);
        path.delete();
        LocalSocket socket = new LocalSocket(LocalSocket.SOCKET_STREAM);
        LocalServerSocket server;
        try {
            socket.bind(new LocalSocketAddress(path.getPath(), LocalSocketAddress.Namespace.FILESYSTEM));
            server = new LocalServerSocket(socket.getFileDescriptor());
        } catch (IOException e) {
            try { socket.close(); } catch (IOException close) { e.addSuppressed(close); }
            Log.w(TAG, "contacts-sync: cannot bind listener");
            return;
        }
        LISTENERS.put(device, socket);
        ExecutorService workers = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, "contacts-serve-" + device.name().toLowerCase(Locale.ROOT));
            t.setDaemon(true);
            return t;
        });
        WORKERS.put(device, workers);
        new Thread(() -> {
            try {
                for (;;) {
                    LocalSocket client = server.accept();
                    try {
                        workers.execute(() -> serve(app, device, client));
                    } catch (RejectedExecutionException rejected) {
                        try { client.close(); } catch (IOException ignored) { }
                        break;
                    }
                }
            } catch (IOException e) {
                synchronized (ContactsSync.class) {
                    LISTENERS.remove(device, socket);
                }
            } finally {
                synchronized (ContactsSync.class) {
                    LISTENERS.remove(device, socket);
                    WORKERS.remove(device, workers);
                }
                workers.shutdownNow();
                try { server.close(); } catch (IOException ignored) { }
                try { socket.close(); } catch (IOException ignored) { }
            }
        }, "contacts-listen-" + device.name().toLowerCase(Locale.ROOT)).start();
    }

    static void pokeIfNeeded(Context c) {
        pokeIfNeeded(c, false);
    }

    private static void pokeIfNeeded(Context c, boolean force) {
        if (c == null) return;
        Context app = c.getApplicationContext();
        Device device = Device.current(app);
        if (!active(app, device)) return;
        start(app, device);
        POKE_EXECUTOR.execute(() -> {
            if (!active(app, device)) return;
            String stamp = readContactsStamp(app);
            if (stamp == null) return;
            long now = SystemClock.elapsedRealtime();
            synchronized (ContactsSync.class) {
                Long lastAt = LAST_POKE_MS.get(device);
                String lastStamp = LAST_POKE_STAMP.get(device);
                if (!force && stamp.equals(lastStamp)
                        && lastAt != null && (now - lastAt) < POKE_MIN_INTERVAL_MS) {
                    return;
                }
                LAST_POKE_MS.put(device, now);
                LAST_POKE_STAMP.put(device, stamp);
            }
            wakeDaemon(new File(device.home(app), "root/private/var/mobile/Media/iDroidInbox"));
        });
    }

    private static void serve(Context app, Device device, LocalSocket peer) {
        long startGen;
        long deleteGen;
        synchronized (ContactsSync.class) {
            startGen = generationFor(device).get();
            deleteGen = deleteGenerationFor(device).get();
            ACTIVE_CLIENTS.put(device, peer);
        }
        try (LocalSocket socket = peer) {
            if (socket.getPeerCredentials().getUid() != Process.myUid()) return;
            socket.setSoTimeout(30_000);
            DataInputStream in = new DataInputStream(new BufferedInputStream(socket.getInputStream()));
            DataOutputStream out = new DataOutputStream(new BufferedOutputStream(socket.getOutputStream()));

            String reqText = ContactsFormatting.readFrame(in);
            if (reqText == null) return;
            JSONObject req = new JSONObject(reqText);
            if (!"sync".equals(req.optString("op"))) return;
            String containerId = ContactsFormatting.trimOrEmpty(req.optString("container_id", ""));
            if (containerId.isEmpty()) {
                ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"missing_container_id\"}");
                return;
            }

            if (!active(app, device) || generationFor(device).get() != startGen) {
                ContactsFormatting.writeFrame(out, "{\"type\":\"disabled\"}");
                return;
            }

            String stamp = readContactsStamp(app);
            if (stamp == null) {
                ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"stamp_query_failed\"}");
                return;
            }

            File stateDir = new File(device.home(app), STATE_DIR_NAME);
            File containerFile = new File(stateDir, CONTAINER_FILE);
            File mapFile = new File(stateDir, MAP_FILE);
            File stampFile = new File(stateDir, STAMP_FILE);

            String storedContainer = "";
            if (containerFile.exists()) {
                try {
                    storedContainer = readUtf8File(containerFile).trim();
                } catch (IOException e) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"state_read_failed\"}");
                    return;
                }
            }

            boolean containerChanged = !storedContainer.isEmpty() && !storedContainer.equals(containerId);
            boolean containerMatches = storedContainer.equals(containerId);
            Map<String, String[]> map;
            boolean mapPersisted;
            if (containerChanged) {
                // Fresh or reinstalled guest local container: ignore old ownership map and stamp.
                map = new LinkedHashMap<>();
                mapPersisted = false;
            } else {
                try {
                    map = loadAndValidateMap(mapFile);
                } catch (CorruptMapException e) {
                    Log.w(TAG, "contacts-sync: ownership map corrupt/unreadable");
                    ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"corrupt_ownership_map\"}");
                    return;
                }
                mapPersisted = true;
            }

            if (containerMatches && stampFile.exists()) {
                String appliedStamp;
                try {
                    appliedStamp = readUtf8File(stampFile).trim();
                } catch (IOException e) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"state_read_failed\"}");
                    return;
                }
                if (!appliedStamp.isEmpty() && stamp.equals(appliedStamp)) {
                    ContactsFormatting.writeFrame(out,
                            new JSONObject().put("type", "unchanged").put("stamp", stamp).toString());
                    return;
                }
            }

            StateSession session = new StateSession(
                    device, deleteGen, stateDir, containerId, stamp, map, containerMatches, mapPersisted);

            ContactsFormatting.writeFrame(out,
                    new JSONObject().put("type", "begin").put("stamp", stamp).toString());

            // Stream the validated ownership map in chunks before contact frames.
            JSONObject batch = new JSONObject();
            int batchLen = 0;
            for (Map.Entry<String, String[]> entry : map.entrySet()) {
                String[] val = entry.getValue();
                batch.put(entry.getKey(), new JSONObject().put("cnId", val[0]).put("hash", val[1]));
                batchLen++;
                if (batchLen >= MAP_BATCH_SIZE) {
                    ContactsFormatting.writeFrame(out,
                            new JSONObject().put("type", "map_batch").put("entries", batch).toString());
                    batch = new JSONObject();
                    batchLen = 0;
                }
            }
            if (batchLen > 0) {
                ContactsFormatting.writeFrame(out,
                        new JSONObject().put("type", "map_batch").put("entries", batch).toString());
            }
            ContactsFormatting.writeFrame(out,
                    new JSONObject().put("type", "map_end").put("count", map.size()).toString());

            int sent = streamContacts(app, device, startGen, in, out, session);
            if (sent == -3) {
                return;
            }
            if (sent < 0) {
                if (sent == -2) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"disabled\"}");
                } else {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"data_query_failed\"}");
                }
                return;
            }

            if (!active(app, device) || generationFor(device).get() != startGen) {
                ContactsFormatting.writeFrame(out, "{\"type\":\"disabled\"}");
                return;
            }

            ContactsFormatting.writeFrame(out, new JSONObject()
                    .put("type", "end")
                    .put("complete", true)
                    .put("count", sent)
                    .put("stamp", stamp)
                    .toString());
            Log.i(TAG, "contacts-sync: streamed " + sent + " contacts");

            handleControlLoop(app, device, startGen, in, out, session, false, true);
        } catch (SecurityException e) {
            Log.w(TAG, "contacts-sync: READ_CONTACTS denied");
        } catch (IOException | JSONException | RuntimeException e) {
            Log.w(TAG, "contacts-sync: stream aborted: " + e.getClass().getSimpleName());
        } finally {
            synchronized (ContactsSync.class) {
                ACTIVE_CLIENTS.remove(device, peer);
            }
        }
    }

    private static String readUtf8File(File file) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        try (FileInputStream fis = new FileInputStream(file)) {
            int n;
            while ((n = fis.read(buf)) >= 0) {
                if (n > 0) baos.write(buf, 0, n);
            }
        }
        return new String(baos.toByteArray(), StandardCharsets.UTF_8);
    }

    private static Map<String, String[]> loadAndValidateMap(File mapFile) throws CorruptMapException {
        Map<String, String[]> map = new LinkedHashMap<>();
        if (!mapFile.exists()) return map;
        String text;
        try {
            text = readUtf8File(mapFile);
        } catch (IOException e) {
            throw new CorruptMapException("read failed", e);
        }
        Object parsed;
        try {
            parsed = new JSONTokener(text).nextValue();
        } catch (JSONException e) {
            throw new CorruptMapException("invalid json", e);
        }
        if (!(parsed instanceof JSONObject)) {
            throw new CorruptMapException("root is not object");
        }
        JSONObject obj = (JSONObject) parsed;
        Iterator<String> keys = obj.keys();
        while (keys.hasNext()) {
            String aid = keys.next();
            if (obj.isNull(aid)) {
                throw new CorruptMapException("null entry");
            }
            Object rawEntry = obj.opt(aid);
            if (!(rawEntry instanceof JSONObject)) {
                throw new CorruptMapException("non-object entry");
            }
            JSONObject entry = (JSONObject) rawEntry;
            Object cnObj = entry.opt("cnId");
            Object hashObj = entry.opt("hash");
            if (!(cnObj instanceof String) || !(hashObj instanceof String)) {
                throw new CorruptMapException("non-string entry fields");
            }
            String cnId = (String) cnObj;
            String hash = (String) hashObj;
            if (!ContactsFormatting.isValidOwnershipEntry(aid, cnId, hash)) {
                throw new CorruptMapException("invalid entry");
            }
            map.put(aid, new String[]{cnId, hash});
        }
        return map;
    }

    private static byte[] serializeMap(Map<String, String[]> map) throws JSONException {
        JSONObject root = new JSONObject();
        for (Map.Entry<String, String[]> entry : map.entrySet()) {
            String[] val = entry.getValue();
            root.put(entry.getKey(), new JSONObject().put("cnId", val[0]).put("hash", val[1]));
        }
        return root.toString().getBytes(StandardCharsets.UTF_8);
    }

    private static void ensureContainerPersisted(StateSession session) throws IOException {
        if (!session.containerPersisted) {
            ContactsFormatting.writeAtomicDurable(
                    session.containerFile,
                    session.containerId.getBytes(StandardCharsets.UTF_8),
                    DURABLE_OPS);
            session.containerPersisted = true;
        }
    }

    private static ControlOutcome handleControlLoop(Context app,
                                                    Device device,
                                                    long startGen,
                                                    DataInputStream in,
                                                    DataOutputStream out,
                                                    StateSession session,
                                                    boolean allowNext,
                                                    boolean allowFinish)
            throws IOException, JSONException {
        while (true) {
            String ctrlText = ContactsFormatting.readFrame(in);
            if (ctrlText == null) return ControlOutcome.ABORTED;
            JSONObject ctrl = new JSONObject(ctrlText);
            String op = ctrl.optString("op");
            if ("prepare_commit".equals(op)) {
                if (!active(app, device) || generationFor(device).get() != startGen) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"disabled\"}");
                    return ControlOutcome.DISABLED;
                }
                Map<String, String[]> pending = new LinkedHashMap<>();
                if (ctrl.has("pending") && !ctrl.isNull("pending")) {
                    Object rawPending = ctrl.opt("pending");
                    if (!(rawPending instanceof JSONObject)) {
                        ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_pending\"}");
                        return ControlOutcome.ABORTED;
                    }
                    JSONObject pendingObj = (JSONObject) rawPending;
                    Iterator<String> keys = pendingObj.keys();
                    while (keys.hasNext()) {
                        String aid = keys.next();
                        Object rawEntry = pendingObj.opt(aid);
                        if (!(rawEntry instanceof JSONObject)) {
                            ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_pending_entry\"}");
                            return ControlOutcome.ABORTED;
                        }
                        JSONObject entry = (JSONObject) rawEntry;
                        Object cnObj = entry.opt("cnId");
                        Object hashObj = entry.opt("hash");
                        if (!(cnObj instanceof String) || !(hashObj instanceof String)) {
                            ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_pending_entry\"}");
                            return ControlOutcome.ABORTED;
                        }
                        String cnId = (String) cnObj;
                        String hash = (String) hashObj;
                        if (!ContactsFormatting.PENDING_HASH.equals(hash)
                                || !ContactsFormatting.isValidOwnershipEntry(aid, cnId, hash)) {
                            ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_pending_entry\"}");
                            return ControlOutcome.ABORTED;
                        }
                        pending.put(aid, new String[]{cnId, hash});
                    }
                }
                byte[] mapBytes = null;
                if (!pending.isEmpty() || !session.mapPersisted) {
                    session.map.putAll(pending);
                    mapBytes = serializeMap(session.map);
                }
                ContactsFormatting.PrepareState prepState = new ContactsFormatting.PrepareState(
                        session.containerPersisted, session.mapPersisted, session.stampInvalidated);
                boolean authorized;
                boolean deleted = false;
                synchronized (stateLockFor(session.device)) {
                    if (deleteGenerationFor(session.device).get() != session.deleteGen) {
                        deleted = true;
                        authorized = false;
                    } else {
                        try {
                            authorized = ContactsFormatting.executePrepareCommit(
                                    () -> active(app, device) && generationFor(device).get() == startGen
                                            && deleteGenerationFor(session.device).get() == session.deleteGen,
                                    prepState,
                                    session.containerFile,
                                    session.containerId,
                                    session.mapFile,
                                    session.stampFile,
                                    mapBytes,
                                    DURABLE_OPS);
                        } catch (IOException e) {
                            session.containerPersisted = prepState.containerPersisted;
                            session.mapPersisted = prepState.mapPersisted;
                            session.stampInvalidated = prepState.stampInvalidated;
                            ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"checkpoint_failed\"}");
                            return ControlOutcome.ABORTED;
                        }
                        session.containerPersisted = prepState.containerPersisted;
                        session.mapPersisted = prepState.mapPersisted;
                        session.stampInvalidated = prepState.stampInvalidated;
                    }
                }
                if (deleted || !authorized) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"disabled\"}");
                    return ControlOutcome.DISABLED;
                }
                ContactsFormatting.writeFrame(out, "{\"type\":\"ok\"}");
            } else if ("commit".equals(op)) {
                Map<String, String[]> puts = new LinkedHashMap<>();
                if (ctrl.has("put") && !ctrl.isNull("put")) {
                    Object rawPut = ctrl.opt("put");
                    if (!(rawPut instanceof JSONObject)) {
                        ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_commit_put\"}");
                        return ControlOutcome.ABORTED;
                    }
                    JSONObject putObj = (JSONObject) rawPut;
                    Iterator<String> keys = putObj.keys();
                    while (keys.hasNext()) {
                        String aid = keys.next();
                        Object rawEntry = putObj.opt(aid);
                        if (!(rawEntry instanceof JSONObject)) {
                            ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_commit_entry\"}");
                            return ControlOutcome.ABORTED;
                        }
                        JSONObject entry = (JSONObject) rawEntry;
                        Object cnObj = entry.opt("cnId");
                        Object hashObj = entry.opt("hash");
                        if (!(cnObj instanceof String) || !(hashObj instanceof String)) {
                            ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_commit_entry\"}");
                            return ControlOutcome.ABORTED;
                        }
                        String cnId = (String) cnObj;
                        String hash = (String) hashObj;
                        if (!ContactsFormatting.isValidOwnershipEntry(aid, cnId, hash)) {
                            ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_commit_entry\"}");
                            return ControlOutcome.ABORTED;
                        }
                        puts.put(aid, new String[]{cnId, hash});
                    }
                }
                List<String> removes = new ArrayList<>();
                if (ctrl.has("remove") && !ctrl.isNull("remove")) {
                    Object rawRemove = ctrl.opt("remove");
                    if (!(rawRemove instanceof JSONArray)) {
                        ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_commit_remove\"}");
                        return ControlOutcome.ABORTED;
                    }
                    JSONArray remArr = (JSONArray) rawRemove;
                    for (int i = 0; i < remArr.length(); i++) {
                        Object item = remArr.opt(i);
                        if (!(item instanceof String) || !ContactsFormatting.isValidAndroidId((String) item)) {
                            ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"invalid_commit_remove\"}");
                            return ControlOutcome.ABORTED;
                        }
                        removes.add((String) item);
                    }
                }
                // Always persist already-committed iOS cards even if opt-out raced the save,
                // unless the guest system itself is being deleted.
                session.map.putAll(puts);
                for (String aid : removes) session.map.remove(aid);
                synchronized (stateLockFor(session.device)) {
                    if (deleteGenerationFor(session.device).get() != session.deleteGen) {
                        ContactsFormatting.writeFrame(out, "{\"type\":\"disabled\"}");
                        return ControlOutcome.DISABLED;
                    }
                    try {
                        ContactsFormatting.writeAtomicDurable(
                                session.mapFile, serializeMap(session.map), DURABLE_OPS);
                        session.mapPersisted = true;
                        ensureContainerPersisted(session);
                    } catch (IOException e) {
                        ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"checkpoint_failed\"}");
                        return ControlOutcome.ABORTED;
                    }
                }
                ContactsFormatting.writeFrame(out, "{\"type\":\"ok\"}");
            } else if ("next".equals(op) && allowNext) {
                if (!active(app, device) || generationFor(device).get() != startGen) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"disabled\"}");
                    return ControlOutcome.DISABLED;
                }
                return ControlOutcome.NEXT;
            } else if ("finish".equals(op) && allowFinish) {
                if (!active(app, device) || generationFor(device).get() != startGen) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"disabled\"}");
                    return ControlOutcome.DISABLED;
                }
                String finishStamp = ctrl.optString("stamp", "");
                if (!session.expectedStamp.equals(finishStamp)) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"stamp_mismatch\"}");
                    return ControlOutcome.ABORTED;
                }
                synchronized (stateLockFor(session.device)) {
                    if (deleteGenerationFor(session.device).get() != session.deleteGen) {
                        ContactsFormatting.writeFrame(out, "{\"type\":\"disabled\"}");
                        return ControlOutcome.DISABLED;
                    }
                    try {
                        if (!session.mapPersisted) {
                            ContactsFormatting.writeAtomicDurable(
                                    session.mapFile, serializeMap(session.map), DURABLE_OPS);
                            session.mapPersisted = true;
                        }
                        ensureContainerPersisted(session);
                        ContactsFormatting.writeAtomicDurable(
                                session.stampFile,
                                (finishStamp + "\n").getBytes(StandardCharsets.UTF_8),
                                DURABLE_OPS);
                    } catch (IOException e) {
                        ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"stamp_write_failed\"}");
                        return ControlOutcome.ABORTED;
                    }
                }
                ContactsFormatting.writeFrame(out, "{\"type\":\"ok\"}");
                return ControlOutcome.DONE;
            } else if ("done".equals(op)) {
                return ControlOutcome.DONE;
            } else {
                ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"unexpected_op\"}");
                return ControlOutcome.ABORTED;
            }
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
            int expectedRows = cur.getCount();
            int rowsRead = 0;
            ContactsFormatting.StampBuilder sb = new ContactsFormatting.StampBuilder();
            while (cur.moveToNext()) {
                rowsRead++;
                long id = cur.getLong(0);
                long updated = cur.isNull(1) ? 0L : cur.getLong(1);
                long photoId = cur.isNull(2) ? 0L : cur.getLong(2);
                sb.add(id, updated, photoId);
            }
            if (!ContactsFormatting.isCursorExhausted(expectedRows, rowsRead, cur.isAfterLast())) {
                return null;
            }
            return sb.build();
        } catch (RuntimeException e) {
            return null;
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
        final Map<String, String[]> phones = new LinkedHashMap<>();
        final Map<String, String[]> emails = new LinkedHashMap<>();
        final List<String> urls = new ArrayList<>();
        final List<String> notes = new ArrayList<>();
        final List<String[]> addrs = new ArrayList<>();
        byte[] photoBlob = null;
        boolean hasPhoto = false;

        ContactData(long rawId) {
            this.rawId = rawId;
            this.id = Long.toString(rawId);
        }

        boolean isEmpty() {
            return fn.isEmpty() && given.isEmpty() && family.isEmpty()
                    && phones.isEmpty() && emails.isEmpty() && org.isEmpty();
        }
    }

    // Returns count streamed on success, -1 on query error, -2 if disabled mid-stream,
    // or -3 if control loop already terminated the session.
    private static int streamContacts(Context c, Device device, long startGen,
                                      DataInputStream in, DataOutputStream out,
                                      StateSession session)
            throws IOException, JSONException {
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

        int sent = 0;
        int batchCount = 0;
        ContactData current = null;
        try (Cursor cur = c.getContentResolver().query(
                ContactsContract.Data.CONTENT_URI,
                projection,
                null,
                null,
                ContactsContract.Data.CONTACT_ID + " ASC")) {
            if (cur == null) return -1;
            int expectedRows = cur.getCount();
            int rowsRead = 0;
            while (cur.moveToNext()) {
                rowsRead++;
                if (!active(c, device) || generationFor(device).get() != startGen) return -2;
                long rawId = cur.getLong(0);
                if (current != null && current.rawId != rawId) {
                    if (emitContact(c, current, out)) {
                        sent++;
                        batchCount++;
                        if (ContactsFormatting.shouldEmitBatchEnd(batchCount, true)) {
                            ContactsFormatting.writeFrame(out, "{\"type\":\"batch_end\"}");
                            ControlOutcome outcome = handleControlLoop(
                                    c, device, startGen, in, out, session, true, false);
                            if (outcome != ControlOutcome.NEXT) return -3;
                            batchCount = 0;
                        }
                    }
                    current = null;
                }
                if (current == null) current = new ContactData(rawId);
                appendRow(cur, current);
            }
            if (!ContactsFormatting.isCursorExhausted(expectedRows, rowsRead, cur.isAfterLast())) {
                return -1;
            }
        } catch (SecurityException e) {
            return -1;
        }
        if (current != null) {
            if (!active(c, device) || generationFor(device).get() != startGen) return -2;
            if (emitContact(c, current, out)) sent++;
        }
        return sent;
    }

    private static void appendRow(Cursor cur, ContactData cd) {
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
                    // DATA4 is ContactsContract.CommonDataKinds.Phone.NORMALIZED_NUMBER (E.164 when available).
                    String normKey = ContactsFormatting.phoneNormKey(d1, d4);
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
                    cd.emails.put(d1.toLowerCase(Locale.ROOT),
                            new String[]{d1, ContactsFormatting.emailType(d2)});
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

    private static boolean emitContact(Context c, ContactData cd, DataOutputStream out)
            throws IOException, JSONException {
        if (cd.isEmpty()) return false;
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
            phones.put(new JSONObject().put("value", p[0]).put("type", p[1]));
        }
        obj.put("phones", phones);

        JSONArray emails = new JSONArray();
        for (String[] e : cd.emails.values()) {
            emails.put(new JSONObject().put("value", e[0]).put("type", e[1]));
        }
        obj.put("emails", emails);

        Collections.sort(cd.urls);
        JSONArray urls = new JSONArray();
        for (String u : cd.urls) urls.put(u);
        obj.put("urls", urls);

        JSONArray addrs = new JSONArray();
        for (String[] a : cd.addrs) {
            addrs.put(new JSONObject()
                    .put("type", a[0])
                    .put("street", a[1])
                    .put("city", a[2])
                    .put("state", a[3])
                    .put("zip", a[4])
                    .put("country", a[5]));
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

        JSONObject msg = new JSONObject()
                .put("type", "contact")
                .put("contact", obj);
        ContactsFormatting.writeFrame(out, msg.toString());
        return true;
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
        cd.photoBlob = null;
        if (raw == null) return "";
        int w = raw.getWidth();
        int h = raw.getHeight();
        int side = Math.min(w, h);
        int outSide = Math.min(side, AVATAR_MAX_SIDE);
        Bitmap cropped = raw;
        if (w != h) {
            cropped = Bitmap.createBitmap(raw, (w - side) / 2, (h - side) / 2, side, side);
        }
        Bitmap finalBmp = cropped;
        if (side > AVATAR_MAX_SIDE) {
            finalBmp = Bitmap.createScaledBitmap(cropped, outSide, outSide, true);
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        finalBmp.compress(Bitmap.CompressFormat.JPEG, AVATAR_JPEG_QUALITY, baos);
        if (finalBmp != cropped) finalBmp.recycle();
        if (cropped != raw) cropped.recycle();
        raw.recycle();
        return Base64.encodeToString(baos.toByteArray(), Base64.NO_WRAP);
    }
}

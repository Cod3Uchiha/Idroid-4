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
import android.net.LocalSocket;
import android.net.LocalSocketAddress;
import android.os.Build;
import android.telephony.SmsManager;
import android.telephony.SubscriptionManager;
import android.util.Log;

import java.io.EOFException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Bidirectional SMS bridge over ikernel's private Unix socket (--sms-socket, kernel/sms.h).
 *
 * Outbound requests arrive directly from ikernel after it verifies the caller is the Apple
 * platform binary com.apple.MobileSMS, so no foreground confirmation dialog is required and no
 * other guest app can initiate a send. Incoming Android SMS (from SmsReceiveReceiver, behind
 * a separate opt-in RECEIVE_SMS setting) are pushed straight to ikernel's MobileSMS-only ring.
 *
 * Both directions are off until opted in from Settings with the corresponding Android permission.
 */
final class GuestSms {
    static final int REQUEST = 43;       // SEND_SMS request code
    static final int REQUEST_RECV = 46;  // RECEIVE_SMS request code
    private static final String TAG = "iDroid";
    private static final String KEY_SEND = "sms-bridge";
    private static final String KEY_RECV = "sms-recv";
    private static final String STRINGS_FILE = ".strings";
    private static final String SOCKET_NAME = "sms.sock";
    private static final String ACTION_SENT = "dev.idroid.panel.SMS_SENT";
    private static final String EXTRA_ID = "id";
    private static final int RECONNECT_MS = 1000;
    private static final int MAX_PENDING_INBOUND = 32;

    private static final AtomicInteger NEXT_REQ = new AtomicInteger(1);
    private static final ConcurrentHashMap<Long, Pending> IN_FLIGHT = new ConcurrentHashMap<>();
    private static final Object LOCK = new Object();
    private static GuestSms instance;

    private final Context context;
    private final File socketFile;
    private final Deque<byte[]> writeQueue = new ArrayDeque<>();
    private boolean started;
    private volatile OutputStream currentOut;
    private Thread readerThread;
    private Thread writerThread;

    private static final class Pending {
        int remaining;
        boolean failed;

        Pending(int parts) {
            this.remaining = parts;
        }
    }

    /** Receives SmsManager's per-part result and reports SENT/FAILED back to ikernel. */
    public static final class SentReceiver extends BroadcastReceiver {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (intent == null || !ACTION_SENT.equals(intent.getAction())) return;
            long id = intent.getLongExtra(EXTRA_ID, 0L);
            if (id <= 0L) return;
            Pending p = IN_FLIGHT.get(id);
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
                IN_FLIGHT.remove(id);
                sendStatus(context, id, sent ? SmsProtocol.STATUS_SENT : SmsProtocol.STATUS_FAILED);
            }
        }
    }

    private GuestSms(Context c) {
        this.context = c.getApplicationContext();
        this.socketFile = socketPath(this.context);
    }

    static File socketPath(Context c) {
        return new File(c.getFilesDir(), SOCKET_NAME);
    }

    private static File dirOf(Context c) {
        return new File(Device.PHONE.home(c), "root/private/var/mobile/Library/Caches/dev.idroid.sms");
    }

    static boolean supported(Context c) {
        return Device.current(c) == Device.PHONE
                && c.getPackageManager().hasSystemFeature(PackageManager.FEATURE_TELEPHONY);
    }

    static boolean optedIn(Context c) {
        return supported(c) && c.getSharedPreferences("panel", Context.MODE_PRIVATE).getBoolean(KEY_SEND, false);
    }

    static boolean granted(Context c) {
        return c.checkSelfPermission(Manifest.permission.SEND_SMS) == PackageManager.PERMISSION_GRANTED;
    }

    static boolean active(Context c) {
        return optedIn(c) && granted(c);
    }

    static boolean recvOptedIn(Context c) {
        return supported(c) && c.getSharedPreferences("panel", Context.MODE_PRIVATE).getBoolean(KEY_RECV, false);
    }

    static boolean recvGranted(Context c) {
        return c.checkSelfPermission(Manifest.permission.RECEIVE_SMS) == PackageManager.PERMISSION_GRANTED;
    }

    static boolean recvActive(Context c) {
        return recvOptedIn(c) && recvGranted(c);
    }

    private static int currentFlags(Context c) {
        int flags = 0;
        if (active(c)) flags |= SmsProtocol.FLAG_SEND_ENABLED;
        if (recvActive(c)) flags |= SmsProtocol.FLAG_RECV_ENABLED;
        return flags;
    }

    static void toggle(Activity a, boolean on) {
        if (on && !granted(a)) {
            a.requestPermissions(new String[] {Manifest.permission.SEND_SMS}, REQUEST);
            return;
        }
        a.getSharedPreferences("panel", Context.MODE_PRIVATE).edit().putBoolean(KEY_SEND, on).apply();
        Context app = a.getApplicationContext();
        sync(app);
    }

    static void toggleRecv(Activity a, boolean on) {
        if (on && !recvGranted(a)) {
            a.requestPermissions(new String[] {Manifest.permission.RECEIVE_SMS}, REQUEST_RECV);
            return;
        }
        a.getSharedPreferences("panel", Context.MODE_PRIVATE).edit().putBoolean(KEY_RECV, on).apply();
        Context app = a.getApplicationContext();
        sync(app);
    }

    static void start(Context c) {
        sync(c.getApplicationContext());
    }

    static void poke(Context c) {
        sync(c.getApplicationContext());
    }

    static void onIncomingSms(Context c, String sender, long dateMs, String body) {
        Context app = c.getApplicationContext();
        if (!recvActive(app)) return;
        byte[] sBytes = SmsProtocol.truncateUtf8(sender, SmsProtocol.MAX_ADDRESS);
        byte[] bBytes = SmsProtocol.truncateUtf8(body, SmsProtocol.MAX_BODY);
        if (sBytes.length == 0 || bBytes.length == 0) return;
        byte[] frame = SmsProtocol.encode(SmsProtocol.OP_INBOUND, 0L, dateMs, sBytes, bBytes);
        GuestSms cur = ensure(app);
        cur.enqueueFrame(frame, true);
    }

    private static void sendStatus(Context c, long id, int status) {
        byte[] frame = SmsProtocol.encode(SmsProtocol.OP_STATUS, id, status, null, null);
        GuestSms cur;
        synchronized (LOCK) {
            cur = instance;
        }
        if (cur != null) cur.enqueueFrame(frame, false);
    }

    private static GuestSms ensure(Context app) {
        synchronized (LOCK) {
            if (instance == null) instance = new GuestSms(app);
            instance.ensureThreadsLocked();
            return instance;
        }
    }

    private static void sync(Context app) {
        int flags = currentFlags(app);
        if (flags != 0) {
            writeStrings(app, dirOf(app));
            GuestSms cur = ensure(app);
            cur.enqueueFrame(SmsProtocol.encode(SmsProtocol.OP_FLAGS, flags, 0L, null, null), false);
            return;
        }
        GuestSms cur;
        synchronized (LOCK) {
            cur = instance;
        }
        if (cur != null) {
            cur.enqueueFrame(SmsProtocol.encode(SmsProtocol.OP_FLAGS, 0L, 0L, null, null), false);
        }
    }

    private void ensureThreadsLocked() {
        if (started) return;
        started = true;
        readerThread = new Thread(this::runLoop, "sms-link");
        readerThread.setDaemon(true);
        readerThread.start();
    }

    private void enqueueFrame(byte[] frame, boolean bounded) {
        synchronized (writeQueue) {
            if (bounded && writeQueue.size() >= MAX_PENDING_INBOUND) {
                writeQueue.pollFirst();
            }
            writeQueue.addLast(frame);
            writeQueue.notifyAll();
        }
    }

    private void runLoop() {
        while (true) {
            try (LocalSocket sock = new LocalSocket()) {
                sock.connect(new LocalSocketAddress(socketFile.getPath(),
                        LocalSocketAddress.Namespace.FILESYSTEM));
                OutputStream out = sock.getOutputStream();
                InputStream in = sock.getInputStream();
                currentOut = out;
                // Push current flags immediately on every (re)connect.
                int flags = currentFlags(context);
                out.write(SmsProtocol.encode(SmsProtocol.OP_FLAGS, flags, 0L, null, null));
                out.flush();

                Thread writer = new Thread(() -> runWriter(out), "sms-link-tx");
                writer.setDaemon(true);
                writerThread = writer;
                writer.start();

                readFrames(in);
            } catch (IOException ignored) {
            } finally {
                currentOut = null;
                synchronized (writeQueue) {
                    writeQueue.notifyAll();
                }
                Thread w = writerThread;
                writerThread = null;
                if (w != null) {
                    w.interrupt();
                }
            }
            try {
                Thread.sleep(RECONNECT_MS);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void runWriter(OutputStream out) {
        while (currentOut == out) {
            byte[] frame;
            synchronized (writeQueue) {
                while (writeQueue.isEmpty() && currentOut == out) {
                    try {
                        writeQueue.wait();
                    } catch (InterruptedException e) {
                        return;
                    }
                }
                if (currentOut != out) return;
                frame = writeQueue.pollFirst();
            }
            if (frame == null) continue;
            try {
                out.write(frame);
                out.flush();
            } catch (IOException e) {
                return;
            }
        }
    }

    private void readFrames(InputStream in) throws IOException {
        byte[] hdr = new byte[SmsProtocol.HEADER_BYTES];
        while (true) {
            readFully(in, hdr);
            SmsProtocol.Frame f = SmsProtocol.decodeHeader(hdr);
            if (f == null) return;
            byte[] a = f.aLen > 0 ? new byte[f.aLen] : null;
            byte[] b = f.bLen > 0 ? new byte[f.bLen] : null;
            if (a != null) readFully(in, a);
            if (b != null) readFully(in, b);
            if (f.op == SmsProtocol.OP_OUTBOUND && f.id > 0 && a != null && b != null) {
                String recipient = new String(a, StandardCharsets.UTF_8);
                String body = new String(b, StandardCharsets.UTF_8);
                handleOutbound(f.id, recipient, body);
            }
        }
    }

    private static void readFully(InputStream in, byte[] buf) throws IOException {
        int off = 0;
        while (off < buf.length) {
            int n = in.read(buf, off, buf.length - off);
            if (n < 0) throw new EOFException();
            off += n;
        }
    }

    private void handleOutbound(long id, String rawRecipient, String body) {
        if (!active(context)) {
            sendStatus(context, id, SmsProtocol.STATUS_FAILED);
            return;
        }
        String recipient = GuestSmsPayload.normalizeNumber(rawRecipient);
        if (recipient == null || body.trim().isEmpty()) {
            sendStatus(context, id, SmsProtocol.STATUS_FAILED);
            return;
        }
        SmsManager sms = smsManager(context);
        if (sms == null) {
            Log.w(TAG, "SMS bridge has no SmsManager");
            sendStatus(context, id, SmsProtocol.STATUS_FAILED);
            return;
        }
        try {
            ArrayList<String> parts = sms.divideMessage(body);
            if (parts == null || parts.isEmpty()) {
                sendStatus(context, id, SmsProtocol.STATUS_FAILED);
                return;
            }
            IN_FLIGHT.put(id, new Pending(parts.size()));
            if (parts.size() == 1) {
                sms.sendTextMessage(recipient, null, parts.get(0), sentIntent(context, id), null);
            } else {
                ArrayList<PendingIntent> intents = new ArrayList<>(parts.size());
                for (int i = 0; i < parts.size(); i++) intents.add(sentIntent(context, id));
                sms.sendMultipartTextMessage(recipient, null, parts, intents, null);
            }
            sendStatus(context, id, SmsProtocol.STATUS_DISPATCHED);
        } catch (RuntimeException e) {
            IN_FLIGHT.remove(id);
            Log.w(TAG, "SMS bridge failed to send: " + e.getClass().getSimpleName());
            sendStatus(context, id, SmsProtocol.STATUS_FAILED);
        }
    }

    @SuppressWarnings("deprecation")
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

    private static PendingIntent sentIntent(Context c, long id) {
        Intent i = new Intent(c, SentReceiver.class)
                .setAction(ACTION_SENT)
                .putExtra(EXTRA_ID, id);
        return PendingIntent.getBroadcast(c, NEXT_REQ.getAndIncrement(), i,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_ONE_SHOT);
    }

    private static void writeStrings(Context c, File dir) {
        try {
            if (!dir.isDirectory() && !dir.mkdirs()) return;
            Context guest = guestContext(c);
            String body = "alert_title=" + oneLine(guest.getString(R.string.sms_bridge_alert_title)) + "\n"
                    + "ok=" + oneLine(guest.getString(android.R.string.ok)) + "\n"
                    + "not_sent=" + oneLine(guest.getString(R.string.sms_bridge_not_sent)) + "\n"
                    + "status_unknown=" + oneLine(guest.getString(R.string.sms_bridge_status_unknown)) + "\n"
                    + "invalid_number=" + oneLine(guest.getString(R.string.sms_bridge_invalid_number)) + "\n"
                    + "single_recipient=" + oneLine(guest.getString(R.string.sms_bridge_single_recipient)) + "\n";
            File target = new File(dir, STRINGS_FILE);
            File tmp = new File(dir, STRINGS_FILE + ".new");
            try (OutputStream out = new FileOutputStream(tmp)) {
                out.write(body.getBytes(StandardCharsets.UTF_8));
            }
            if (!tmp.renameTo(target)) tmp.delete();
        } catch (IOException | RuntimeException e) {
            Log.w(TAG, "cannot write SMS bridge strings: " + e);
        }
    }

    private static Context guestContext(Context c) {
        Configuration config = new Configuration(c.getResources().getConfiguration());
        config.setLocales(AppLanguage.guestLocales(c));
        return c.createConfigurationContext(config);
    }

    private static String oneLine(String s) {
        return s == null ? "" : s.replace('\r', ' ').replace('\n', ' ');
    }
}

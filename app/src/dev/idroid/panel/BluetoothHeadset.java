// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.Manifest;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothSocket;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.ParcelUuid;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;

import org.lsposed.hiddenapibypass.HiddenApiBypass;

import java.io.File;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;

/**
 * Control channel of the Apple headset that plays the guest's audio. The
 * guest exchanges messages with the headset itself, so its model, features
 * and proof of authenticity are always the headset's own. Nothing here
 * answers, changes or logs a message. Only the first is sent again, on a
 * new channel, when the headset stays silent. The headset's proof covers the
 * address of this phone, which Android does not tell an app. The headset
 * does, and iOS's controller gets it the next time it starts.
 */
final class BluetoothHeadset implements BluetoothSink.Headset {
    private static final ParcelUuid SERVICE =
            ParcelUuid.fromString("74ec2172-0bad-4d01-8f77-997b2be0722a");
    private static final ParcelUuid DEVICE_ID =
            ParcelUuid.fromString("00001200-0000-1000-8000-00805f9b34fb");
    // Hidden in BluetoothDevice, as is sdpSearch.
    private static final String FOUND = "android.bluetooth.device.action.SDP_RECORD";
    private static final String RECORD = "android.bluetooth.device.extra.SDP_RECORD";
    private static final int LOOKUP_MS = 3000;
    // AirPods stay silent on their second channel since they connected, when
    // another app on the phone has the first, as HyperOS does. The next one
    // works. The same message again on the silent channel gets an error. They
    // answer within 100 ms. 24B156 gives up after six seconds.
    private static final int ANSWER_MS = 500, CHANNELS = 4;
    // The phones the headset is connected to: their number at 8, then the
    // address of each and two bytes about it.
    private static final byte[] PHONES = {4, 0, 4, 0, 0x2e, 0};
    private static final String ADDRESS = "bluetooth-address"; // kernel/bluetooth.cpp reads it

    // A headset keeps its identity. Look it up once per run of the app.
    private static BluetoothDevice known;
    private static int[] knownIdentity;

    private static FutureTask<int[]> search; // main thread
    private static BluetoothDevice searched;

    private final BluetoothDevice device;
    private final int[] identity;
    private final File home;
    private final FileDescriptor[] wake;
    private Link link; // owner thread

    private BluetoothHeadset(BluetoothDevice device, int[] identity, File home) throws ErrnoException {
        this.device = device;
        this.identity = identity;
        this.home = home;
        wake = Os.pipe();
        for (FileDescriptor fd : wake) Os.fcntlInt(fd, OsConstants.F_SETFL, OsConstants.O_NONBLOCK);
    }

    /**
     * Ask Android for the headset's Device ID, for at most three seconds and
     * not on the main thread. Null for any other headset or without an
     * answer. The guest then keeps its ordinary audio sink.
     */
    static BluetoothHeadset find(Context context, BluetoothDevice device) {
        try {
            int[] identity = identify(context, device);
            return identity == null ? null : new BluetoothHeadset(device, identity, Kernel.home(context));
        } catch (ErrnoException | RuntimeException unavailable) {
            return null;
        }
    }

    private static synchronized int[] identify(Context context, BluetoothDevice device) {
        ParcelUuid[] services = device.getUuids();
        if (services == null || !Arrays.asList(services).contains(SERVICE)) return null;
        if (!device.equals(known)) {
            int[] identity = lookup(context, device);
            if (identity == null) return null;
            known = device;
            knownIdentity = identity;
        }
        return knownIdentity;
    }

    /**
     * The Bluetooth company number in the headset's Device ID, 0 without one
     * or -1 while Android still looks. Main thread, call again until then.
     */
    static int company(Context context, BluetoothDevice device) {
        if (!device.equals(searched)) {
            FutureTask<int[]> next = new FutureTask<>(() -> identify(context, device));
            new Thread(next, "bt-identity").start();
            search = next;
            searched = device;
        }
        if (!search.isDone()) return -1;
        searched = null; // a later connection looks again after a failure
        try {
            int[] identity = search.get();
            return identity == null || identity[1] != 1 ? 0 : identity[2];
        } catch (InterruptedException | ExecutionException unavailable) {
            return 0;
        }
    }

    private static int[] lookup(Context context, BluetoothDevice device) {
        ArrayBlockingQueue<Object> found = new ArrayBlockingQueue<>(1);
        BroadcastReceiver receiver = new BroadcastReceiver() {
            @Override public void onReceive(Context c, Intent intent) {
                Object record = intent.getParcelableExtra(RECORD);
                if (record != null && device.equals(intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE))
                        && DEVICE_ID.equals(intent.getParcelableExtra(BluetoothDevice.EXTRA_UUID)))
                    found.offer(record);
            }
        };
        // Only the Bluetooth service holds this permission.
        context.registerReceiver(receiver, new IntentFilter(FOUND), Manifest.permission.BLUETOOTH_PRIVILEGED, null,
                Context.RECEIVER_EXPORTED);
        try {
            HiddenApiBypass.invoke(BluetoothDevice.class, device, "sdpSearch", DEVICE_ID);
            Object record = found.poll(LOOKUP_MS, TimeUnit.MILLISECONDS);
            if (record == null) return null;
            String[] fields = {"SpecificationId", "VendorIdSource", "VendorId", "ProductId", "Version"};
            int[] identity = new int[fields.length];
            for (int i = 0; i < fields.length; ++i)
                identity[i] = (Integer) HiddenApiBypass.invoke(record.getClass(), record, "get" + fields[i]);
            return identity;
        } catch (InterruptedException stopping) {
            Thread.currentThread().interrupt();
            return null;
        } catch (Exception | LinkageError unavailable) {
            return null; // a different API on this Android version
        } finally {
            context.unregisterReceiver(receiver);
        }
    }

    // Android has no public API for a Classic L2CAP socket. The caller has
    // already verified the bond and the key size of the encrypted link.
    private static BluetoothSocket socket(BluetoothDevice device) throws IOException {
        try {
            return (BluetoothSocket) HiddenApiBypass.invoke(BluetoothDevice.class, device,
                    "createInsecureL2capSocket", BluetoothSink.HEADSET_PSM);
        } catch (Exception | LinkageError unavailable) {
            throw new IOException("No L2CAP socket", unavailable);
        }
    }

    /** This phone's address in a message from the headset, null if it has none or not for sure. */
    static byte[] phone(byte[] message, int length) {
        if (length != PHONES.length + 11 || message[8] != 1) return null;
        for (int i = 0; i < PHONES.length; ++i)
            if (message[i] != PHONES[i]) return null;
        return Arrays.copyOfRange(message, 9, 15);
    }

    static synchronized void remember(File home, byte[] address) {
        File file = new File(home, ADDRESS), next = new File(home, ADDRESS + ".new");
        try {
            if (file.exists() && Arrays.equals(Files.readAllBytes(file.toPath()), address)) return;
            try (FileOutputStream out = new FileOutputStream(next)) { out.write(address); }
            if (!next.renameTo(file)) next.delete();
        } catch (IOException unsaved) {
            next.delete(); // the next message brings it again
        }
    }

    private static void close(BluetoothSocket socket) {
        if (socket == null) return;
        try { socket.close(); }
        catch (IOException | RuntimeException ignored) { }
    }

    /** Readable when pump has something to do. */
    FileDescriptor wake() { return wake[0]; }

    @Override public int[] identity() { return identity; }

    @Override public void open() {
        close();
        link = new Link();
        new Thread(link, "bt-headset").start();
    }

    @Override public void send(byte[] message) {
        // A headset that stopped reading ends this channel, not the audio.
        if (link != null && !link.output.offer(message)) link.end();
    }

    @Override public void close() {
        if (link != null) link.end();
        link = null;
    }

    /** Owner thread, at the end of the guest link. */
    void release() {
        close();
        synchronized (wake) {
            for (FileDescriptor fd : wake) {
                try { Os.close(fd); }
                catch (ErrnoException ignored) { }
            }
        }
    }

    /** Owner thread. Hand the headset's news to the guest in order. */
    void pump(BluetoothSink sink) throws IOException {
        try {
            byte[] drained = new byte[64];
            while (Os.read(wake[0], drained, 0, drained.length) == drained.length) { }
        } catch (ErrnoException empty) {
            if (empty.errno != OsConstants.EAGAIN) throw new IOException(empty);
        }
        Link current = link;
        if (current == null) return;
        boolean ended = current.ended; // before the queue, which it no longer fills
        if (!current.reported) {
            if (!current.connected && !ended) return;
            current.reported = true;
            if (!current.connected) link = null;
            sink.headsetOpened(current.connected);
            if (!current.connected) return;
        }
        byte[] message;
        while (link == current && sink.headsetReady() && (message = current.input.poll()) != null)
            sink.headsetMessage(message);
        if (ended && link == current && current.input.isEmpty()) {
            link = null;
            sink.headsetClosed();
        }
    }

    /** One connection. The guest can open another after this one ends. */
    private final class Link implements Runnable {
        final ArrayBlockingQueue<byte[]> input = new ArrayBlockingQueue<>(64);
        final ArrayBlockingQueue<byte[]> output = new ArrayBlockingQueue<>(64);
        final CountDownLatch answered = new CountDownLatch(1);
        volatile boolean connected, ended;
        boolean reported; // owner thread
        private Thread writer;
        private BluetoothSocket socket;

        @Override public void run() {
            try {
                BluetoothSocket s = connect();
                if (s == null) return;
                connected = true;
                signal();
                byte[] first = output.take();
                s.getOutputStream().write(first);
                for (int i = 1; i < CHANNELS && !answered.await(ANSWER_MS, TimeUnit.MILLISECONDS); ++i) {
                    if (!drop(s)) break;
                    s = connect();
                    if (s == null) return;
                    s.getOutputStream().write(first);
                }
                OutputStream out = s.getOutputStream();
                while (!ended) out.write(output.take());
            } catch (IOException | InterruptedException | RuntimeException closed) {
                // Refused, disconnected or no longer wanted.
            } finally {
                end();
            }
        }

        // Null when the channel is no longer wanted.
        private BluetoothSocket connect() throws IOException {
            BluetoothSocket s = socket(device);
            synchronized (this) {
                if (!ended) socket = s;
                writer = Thread.currentThread();
            }
            if (ended) {
                BluetoothHeadset.close(s);
                return null;
            }
            s.connect();
            new Thread(() -> read(s), "bt-headset-read").start();
            return s;
        }

        // Gives up a silent channel, unless its answer has just come.
        private boolean drop(BluetoothSocket s) {
            synchronized (this) {
                if (socket != s || answered.getCount() == 0) return false;
                socket = null;
            }
            BluetoothHeadset.close(s);
            return true;
        }

        private synchronized boolean accept(BluetoothSocket s) {
            if (socket != s) return false;
            answered.countDown();
            return true;
        }

        // L2CAP keeps message boundaries. Each read returns one message.
        private void read(BluetoothSocket s) {
            byte[] data = new byte[Math.max(1024, s.getMaxReceivePacketSize())];
            try {
                InputStream in = s.getInputStream();
                for (int n; !ended && (n = in.read(data)) > 0; ) {
                    if (!accept(s) || !input.offer(Arrays.copyOf(data, n))) break;
                    signal();
                    byte[] phone = phone(data, n);
                    if (phone != null) remember(home, phone);
                }
            } catch (IOException | RuntimeException closed) {
                // The headset or the owner closed the channel.
            } finally {
                if (current(s)) end();
            }
        }

        private synchronized boolean current(BluetoothSocket s) { return socket == s; }

        void end() {
            BluetoothSocket s;
            synchronized (this) {
                if (ended && socket == null) return;
                ended = true;
                s = socket;
                socket = null;
                if (writer != null && writer != Thread.currentThread()) writer.interrupt();
            }
            BluetoothHeadset.close(s);
            signal();
        }

        private void signal() {
            synchronized (wake) {
                try {
                    if (wake[1].valid()) Os.write(wake[1], new byte[1], 0, 1);
                } catch (ErrnoException | IOException full) {
                    // The owner already has a wakeup waiting.
                }
            }
        }
    }
}

// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothProfile;
import android.bluetooth.EncryptionStatus;
import android.content.Context;
import android.media.AudioAttributes;
import android.media.AudioDeviceInfo;
import android.media.AudioFocusRequest;
import android.media.AudioFormat;
import android.media.AudioManager;
import android.media.AudioTrack;
import android.net.LocalSocket;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructPollfd;
import android.util.Log;

import java.io.FileDescriptor;
import java.io.IOException;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/** One foreground guest link, either verified A2DP or a selected secure iAP2 socket. */
final class BluetoothOutput implements BluetoothSink.Output, Runnable {
    private static final AudioAttributes MEDIA = media();

    // iOS makes the sound for this headset, Spatial Audio included. Android's would come on top.
    private static AudioAttributes media() {
        AudioAttributes.Builder media = new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC);
        if (Build.VERSION.SDK_INT >= 32)
            media.setSpatializationBehavior(AudioAttributes.SPATIALIZATION_BEHAVIOR_NEVER);
        return media.build();
    }

    private final Context context;
    private final BluetoothDevice device;
    private final LocalSocket socket;
    private final FileDescriptor fd;
    private final int generation;
    private final BluetoothCarPlay.Session car;
    // No panel is on the screen. The guest's sound then needs the same
    // permission as through the speaker, see BackgroundService.
    static volatile boolean hidden;
    private static final int SETTLE_MS = 1500;
    private static volatile String linked;
    private static volatile boolean ownVolume;
    private static volatile long ownVolumeUntil;
    private volatile boolean stopped;
    private volatile boolean blurred; // the panel has lost its focus since this link opened
    private AudioTrack track;
    private final BluetoothFocus focus;
    private BluetoothPace pace; // owner thread, as written
    private int written; // frames, wraps like the playback position
    private BluetoothAac aac; // owner thread
    private final short[] decoded = new short[4 * 2048];
    private volatile boolean paused;

    BluetoothOutput(Context context, BluetoothDevice device, LocalSocket socket, BluetoothCarPlay.Session car) {
        this.context = context.getApplicationContext();
        this.device = device;
        this.socket = socket;
        fd = socket.getFileDescriptor();
        generation = Kernel.generation();
        this.car = car;
        focus = new BluetoothFocus(new Focus());
    }

    private final class Focus implements BluetoothFocus.Host {
        private final AudioManager manager = context.getSystemService(AudioManager.class);
        private AudioFocusRequest request;

        @Override public int request(int claim) {
            if (manager == null) return BluetoothFocus.GRANTED;
            request = new AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
                    .setAudioAttributes(MEDIA)
                    .setOnAudioFocusChangeListener(change -> focus.changed(claim, change),
                            new Handler(Looper.getMainLooper()))
                    .setWillPauseWhenDucked(true) // the track's own volume does it
                    .setAcceptsDelayedFocusGain(true).build();
            return manager.requestAudioFocus(request);
        }

        @Override public void abandon() {
            if (request != null) manager.abandonAudioFocusRequest(request);
            request = null;
        }

        @Override public void pause() {
            new Thread(() -> {
                try {
                    PanelLink.tap(PanelLink.socketPath(context), PanelLink.USAGE_PAUSE);
                } catch (IOException e) {
                    Log.w("iDroid", "iOS was not told to pause", e);
                }
            }, "bt-pause").start();
        }
    }

    private static boolean matches(AudioDeviceInfo port, BluetoothDevice device) {
        return port != null && port.getType() == AudioDeviceInfo.TYPE_BLUETOOTH_A2DP
                && device.getAddress().equalsIgnoreCase(port.getAddress());
    }

    // Before a player exists, getAudioDevicesForAttributes can predict
    // the speaker even with a connected A2DP port. Inspect the actual
    // output ports and reject multiple sinks or redacted addresses.
    private static AudioDeviceInfo port(Context context) {
        AudioManager manager = context.getSystemService(AudioManager.class);
        if (manager == null) return null;
        AudioDeviceInfo result = null;
        for (AudioDeviceInfo info : manager.getDevices(AudioManager.GET_DEVICES_OUTPUTS)) {
            if (info.getType() != AudioDeviceInfo.TYPE_BLUETOOTH_A2DP) continue;
            if (result != null) return null;
            result = info;
        }
        return result;
    }

    static BluetoothDevice active(Context context, BluetoothAdapter adapter) {
        AudioDeviceInfo info = port(context);
        if (info == null) return null;
        String address = info.getAddress().toUpperCase(Locale.ROOT);
        if (!BluetoothAdapter.checkBluetoothAddress(address)) return null;
        BluetoothDevice device = adapter.getRemoteDevice(address);
        return keySize(context, device) != 0 ? device : null;
    }

    // A bond by itself is not an audio connection. Do not change the host's
    // active device, connect a profile, or accept an ambiguous media route.
    static int keySize(Context context, BluetoothDevice device) {
        BluetoothAdapter adapter = BluetoothLink.adapter(context);
        if (adapter == null || adapter.getProfileConnectionState(BluetoothProfile.A2DP)
                != BluetoothProfile.STATE_CONNECTED || !matches(port(context), device)
                || device.getBondStatus(BluetoothDevice.TRANSPORT_BREDR) == null) return 0;
        EncryptionStatus status = device.getEncryptionStatus(BluetoothDevice.TRANSPORT_BREDR);
        int bytes = status == null ? 0 : status.getKeySize();
        return bytes >= 7 && bytes <= 16 ? bytes : 0;
    }

    // Android's own Wi-Fi prompt takes the panel's focus. A car can turn off
    // its access point as soon as this link closes, so keep the link for as
    // long as the approved request lasts, and no longer than that even if the
    // focus is back first. A headset stays connected, as it does on an iPhone:
    // a guest that lost it does not connect again by itself.
    private boolean allowed() {
        return car == null || !blurred || car.joining();
    }

    /** Main thread. False if the link has to close with the focus. */
    boolean focus(boolean foreground) {
        if (!foreground) blurred = true;
        return allowed();
    }

    /** True if this link outlives the panel's focus and its Activity. */
    boolean stays() { return car == null; }

    /** The address of the headset the guest plays to by itself, or null. */
    static String linked() { return linked; }

    /**
     * Whether the guest sets Android's media volume through its headset. The
     * level it reports for its own speaker is then not the one that is heard.
     * Also for a moment afterwards, until iOS is back on its speaker.
     */
    static boolean controlsVolume() {
        return ownVolume || SystemClock.elapsedRealtime() < ownVolumeUntil;
    }

    private static void controlsVolume(boolean now) {
        if (ownVolume && !now) ownVolumeUntil = SystemClock.elapsedRealtime() + SETTLE_MS;
        ownVolume = now;
    }

    @Override public BluetoothVolume.Level level() {
        AudioManager manager = car == null ? context.getSystemService(AudioManager.class) : null;
        if (manager == null) return null;
        int max = Math.max(1, manager.getStreamMaxVolume(AudioManager.STREAM_MUSIC));
        return new BluetoothVolume.Level() {
            @Override public float get() {
                return manager.getStreamVolume(AudioManager.STREAM_MUSIC) / (float) max;
            }

            @Override public float set(float level) {
                int step = Math.round(level * max);
                if (manager.getStreamVolume(AudioManager.STREAM_MUSIC) != step)
                    manager.setStreamVolume(AudioManager.STREAM_MUSIC, step, 0);
                // Android can refuse a level that is too loud.
                return manager.getStreamVolume(AudioManager.STREAM_MUSIC) == step ? level : get();
            }
        };
    }

    @Override public void run() {
        // Look before the guest searches our records. Its first packets wait
        // in the socket meanwhile.
        BluetoothHeadset headset = car == null && !stopped && keySize(context, device) != 0
                ? BluetoothHeadset.find(context, device) : null;
        BluetoothSink sink = car != null ? new BluetoothSink(this, car, false)
                : headset != null ? new BluetoothSink(this, headset) : new BluetoothSink(this);
        if (car != null) car.attachOwner();
        try (LocalSocket owned = socket) {
            StructPollfd p = new StructPollfd();
            p.fd = fd;
            p.events = (short) OsConstants.POLLIN;
            StructPollfd news = new StructPollfd();
            news.events = (short) OsConstants.POLLIN;
            if (headset != null) news.fd = headset.wake();
            StructPollfd[] fds = headset == null ? new StructPollfd[]{p} : new StructPollfd[]{p, news};
            byte[] data = new byte[BluetoothSink.MTU + 5];
            long checkAt = 0;
            long headsetAt = headset == null ? Long.MAX_VALUE : 0;
            long discoverAt = car == null || !CarPlay.enabled(context) ? Long.MAX_VALUE
                    : SystemClock.elapsedRealtime() + 1500;
            while (!stopped && generation == Kernel.generation()) {
                long now = SystemClock.elapsedRealtime();
                if (now >= checkAt) {
                    if (!allowed()) break;
                    if (car != null) {
                        if (!Kernel.carPlayBluetooth() || !BluetoothLink.permitted(context) || car.keySize() < 0) break;
                    } else if (keySize(context, device) == 0) break;
                    checkAt = now + 250;
                    controlsVolume(sink.controlsVolume());
                    if (car == null && sink.opened()) linked = device.getAddress();
                    sink.volumeChanged();
                }
                if (now >= discoverAt) {
                    discoverAt = Long.MAX_VALUE;
                    sink.startCarPlayClient();
                }
                boolean rfcommLive = false;
                if (car != null) {
                    // Drain any queued input from a retiring reader before switching to a
                    // staged replacement and triggering guest-side CarPlay restart.
                    car.pump();
                    if (car.consumeReattachNeeded()) {
                        discoverAt = Long.MAX_VALUE;
                        sink.restartCarPlayClient();
                    }
                    rfcommLive = car.hasAttachedSocket();
                }
                if (headset != null) headset.pump(sink);
                if (headsetAt == 0 && sink.opened()) headsetAt = now + 300;
                else if (headsetAt != 0 && now >= headsetAt) {
                    headsetAt = Long.MAX_VALUE;
                    sink.startHeadset();
                }
                // Poll at 10 ms only while RFCOMM is actively streaming iAP2; once the head unit
                // hands off to Wi-Fi CarPlay and drops RFCOMM, drop back to 250 ms to avoid
                // 100 Hz idle wakeups while the virtual ACL stays open.
                if (Os.poll(fds, rfcommLive ? 10 : 250) == 0 || p.revents == 0) continue;
                if (p.revents != OsConstants.POLLIN) break;
                int n = Os.read(fd, data, 0, data.length);
                if (n <= 0 || n == data.length || stopped) break;
                sink.receive(Arrays.copyOf(data, n));
            }
        } catch (ErrnoException | IOException | RuntimeException ignored) {
            // Peer closed, invalid packet or lost permission. Drop the guest link.
        } finally {
            sink.close();
            if (headset != null) headset.release();
            if (aac != null) aac.close();
            if (car == null) {
                controlsVolume(false);
                linked = null;
            }
            stop();
        }
    }

    @Override public void send(byte[] pdu) throws IOException {
        try {
            if (stopped || Os.write(fd, pdu, 0, pdu.length) != pdu.length) throw new IOException();
        } catch (ErrnoException e) {
            throw new IOException(e);
        }
    }

    @Override public void play(int rate, short[] samples, int count) throws IOException {
        if (car != null) throw new IOException("No A2DP route");
        if (hidden && !BackgroundService.audioWanted(context)) {
            pause();
            return;
        }
        AudioTrack player;
        synchronized (this) {
            if (stopped) throw new IOException();
            if (track == null) {
                AudioDeviceInfo target = port(context);
                if (!matches(target, device)) throw new IOException();
                track = new AudioTrack.Builder()
                        .setAudioAttributes(MEDIA)
                        .setAudioFormat(new AudioFormat.Builder()
                                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                                .setChannelMask(AudioFormat.CHANNEL_OUT_STEREO)
                                .setSampleRate(rate).build())
                        .setBufferSizeInBytes(rate * BluetoothPace.BUFFER_MS / 1000 * 4)
                        .setTransferMode(AudioTrack.MODE_STREAM).build();
                if (!track.setPreferredDevice(target)) throw new IOException();
                pace = new BluetoothPace(rate);
                written = 0;
                track.setStartThresholdInFrames(pace.keep);
                track.play();
            }
            player = track;
        }
        // The preferred device is only a hint. Verify the actual routes
        // for every batch, including after the track has started playing.
        List<AudioDeviceInfo> routes = player.getRoutedDevices();
        if (routes.size() != 1 || !matches(routes.get(0), device) || stopped) throw new IOException();
        player.setVolume(focus.play(samples, count, SystemClock.elapsedRealtime()));
        // Never wait for the player. The guest's next packets would queue up behind it.
        if (!pace.play(samples, count, written - player.getPlaybackHeadPosition())) return;
        int n = player.write(samples, 0, count, AudioTrack.WRITE_NON_BLOCKING);
        if (n < 0) throw new IOException();
        written += n / 2;
    }

    @Override public boolean aac() { return BluetoothAac.available(); }

    @Override public void playAac(int rate, byte[] frame) throws IOException {
        if (aac == null || aac.rate != rate) {
            if (aac != null) aac.close();
            aac = null;
            aac = new BluetoothAac(rate);
        } else if (paused) aac.flush(); // what it still holds is from before
        paused = false;
        int count = aac.decode(frame, decoded);
        if (count > 0) play(rate, decoded, count);
    }

    @Override public synchronized void pause() {
        paused = true;
        focus.release();
        AudioTrack player = track;
        track = null;
        if (player != null) {
            try {
                player.pause();
                player.flush();
            } finally {
                player.release();
            }
        }
    }

    synchronized void stop() {
        stopped = true;
        if (car != null) car.close();
        pause();
    }
}

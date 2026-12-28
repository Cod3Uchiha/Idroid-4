// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.IOException;
import java.util.Arrays;

/**
 * One guest-facing A2DP sink with an optional iAP2 accessory. Basic
 * L2CAP and SDP (Core Vol 3 A/B), single-packet AVDTP, SBC and AAC (A2DP §4.3, §4.5).
 * No HCI, service queries or compressed media are forwarded to the radio.
 * An Apple headset's control messages pass through unchanged, see Headset.
 */
final class BluetoothSink {
    interface Output {
        void send(byte[] pdu) throws IOException;
        void play(int rate, short[] samples, int count) throws IOException;
        void pause();
        // The guest's SBC overflows in bass that Spatial Audio makes louder than full scale, AAC does not.
        default boolean aac() { return false; }
        default void playAac(int rate, byte[] frame) throws IOException { throw new IOException(); }
        // Null leaves the volume to the guest, which then scales the samples.
        default BluetoothVolume.Level level() { return null; }
    }

    /**
     * The control channel of the real headset that plays this audio. The
     * guest talks to the headset itself, which reports its own model and
     * features. Either end may open the channel: 24B156 connects to older
     * models and publishes a service that newer models connect to.
     * Report the result of open, messages and a disconnection
     * on the thread that calls receive, and never from inside a callback.
     */
    interface Headset {
        // The headset's Device ID: specification, vendor ID source, vendor,
        // product and version (Device ID Profile 1.3, 5).
        int[] identity();
        void open(); // answered by headsetOpened, also when the sink starts it
        void send(byte[] message) throws IOException;
        void close();
    }

    static final int MTU = 1000;
    // What 24B156 takes on its headset channel. AirPods send more than MTU there.
    static final int HEADSET_MTU = 2582;
    static final int HEADSET_PSM = 0x1001;
    private static final int SDP = 0x40, SIGNAL = 0x41, MEDIA = 0x42, RFCOMM = 0x43, SDP_CLIENT = 0x44,
            HEADSET = 0x45, VOLUME = 0x46;
    private static final int SBC = 1 << 2, AAC = 2 << 2; // stream endpoints
    private final Output output;
    private final Channel[] channels;
    private final BluetoothRfcomm rfcomm;
    private final Headset headset;
    private final BluetoothVolume volume;
    private final byte[][] identity;
    private final boolean audio, aac;
    private BluetoothRfcommClient client;
    private boolean reconnectCarPlay;
    private int guestPsm; // the guest's own control service, while this end connects to it
    private int foundPsm; // the same before that
    private boolean headsetWanted, headsetGone;
    private int serverChannel;
    private int identifier;
    private int endpoint; // the one the guest configured
    private byte[] configuration;
    private boolean opened, streaming;
    private int rate;
    private BluetoothSbc decoder;
    private BluetoothLatm latm;
    private BluetoothPeaks peaks;
    private final float[] decoded = new float[15 * 256];
    private final short[] pcm = new short[15 * 256];

    BluetoothSink(Output output) { this(output, null, true, null); }

    BluetoothSink(Output output, Headset headset) { this(output, null, true, headset); }

    BluetoothSink(Output output, BluetoothRfcomm.Factory accessory) {
        this(output, accessory, true);
    }

    BluetoothSink(Output output, BluetoothRfcomm.Factory accessory, boolean audio) {
        this(output, accessory, audio, null);
    }

    private BluetoothSink(Output output, BluetoothRfcomm.Factory accessory, boolean audio, Headset headset) {
        this.output = output;
        this.audio = audio;
        aac = audio && output.aac();
        this.headset = headset;
        BluetoothVolume.Level level = audio ? output.level() : null;
        volume = level == null ? null : new BluetoothVolume(level);
        identity = headset == null ? null : identity(headset.identity(), volume != null);
        channels = new Channel[volume != null ? 7 : headset != null ? 6 : accessory == null ? 3 : audio ? 4 : 5];
        for (int i = 0; i < channels.length; ++i) channels[i] = new Channel(SDP + i);
        rfcomm = accessory == null ? null : new BluetoothRfcomm(toGuest -> {
            // While retiring the old CarPlay channels for a replacement socket, never let
            // the retiring RFCOMM channel claim the replacement before teardown finishes.
            if (reconnectCarPlay) throw new IOException("CarPlay RFCOMM retiring");
            return accessory.open(toGuest);
        }, frame -> send(channel(RFCOMM).remote, frame));
    }

    void close() {
        if (rfcomm != null) rfcomm.close();
        if (headset != null) headset.close();
    }

    // The real headset accepted or refused the channel the guest asked for.
    void headsetOpened(boolean accepted) throws IOException {
        Channel ch = channel(HEADSET);
        if (guestPsm != 0) {
            if (accepted) connectToGuest(ch, guestPsm);
            else guestPsm = 0;
            return;
        }
        if (ch.opening == 0) return; // the guest gave up meanwhile
        int id = ch.opening, remote = ch.remote;
        ch.opening = 0;
        if (!accepted) ch.remote = 0;
        signal(3, id, bytes(accepted ? ch.local : 0, 0, remote, remote >> 8, accepted ? 0 : 4, 0, 0, 0));
        if (accepted) configuration(ch, remote);
    }

    /** True once the guest can take a message from the headset. */
    boolean headsetReady() throws IOException { return channel(HEADSET).ready(); }

    void headsetMessage(byte[] message) throws IOException {
        Channel ch = channel(HEADSET);
        require(ch.ready());
        // A message is never split. Without room for it, end just this channel.
        if (message.length > Math.min(ch.mtu, HEADSET_MTU)) {
            headset.close();
            headsetClosed();
        } else send(ch.remote, message);
    }

    void headsetClosed() throws IOException {
        Channel ch = channel(HEADSET);
        if (guestPsm != 0) headsetGone = true; // the guest's answer is still to come
        if (ch.remote == 0 || ch.opening != 0 || ch.closing != 0) return;
        ch.closing = nextId();
        signal(6, ch.closing, bytes(ch.remote, ch.remote >> 8, ch.local, 0));
    }

    /** True while the guest sends full-scale samples and sets this end's volume instead. */
    boolean controlsVolume() { return volume != null && volume.used(); }

    /** Tells the guest about a level it did not set. */
    void volumeChanged() throws IOException {
        if (volume == null || !channel(VOLUME).ready()) return;
        byte[] news = volume.changed();
        if (news != null) send(channel(VOLUME).remote, news);
    }

    /** True while the guest's audio connection is set up. */
    boolean opened() { return opened; }

    // With its AACPServerConnection feature 24B156 publishes a control
    // service of its own, which newer headsets connect to. It answers this
    // lookup at once only during its own lookup of the headset, and
    // otherwise holds it back for good.
    private void findGuestControl() throws IOException {
        if (headset == null || client != null) return;
        client = new BluetoothRfcommClient(GUEST_CONTROL_UUID, false);
        connectToGuest(channel(SDP_CLIENT), 1);
    }

    // Called once with audio set up, after the guest had the chance to open
    // the channel itself.
    void startHeadset() throws IOException {
        headsetWanted = true;
        openGuestControl();
    }

    private void openGuestControl() throws IOException {
        Channel ch = channel(HEADSET);
        if (!headsetWanted || foundPsm == 0 || ch.remote != 0 || ch.pending != 0) return;
        guestPsm = foundPsm;
        foundPsm = 0;
        headset.open(); // the guest gets the channel only if the headset accepts it
    }

    // Called once on the selected head unit's serial-only ACL. Give iOS
    // first choice of role. Never run two multiplexers on the same link.
    void startCarPlayClient() throws IOException {
        if (rfcomm == null || audio || client != null || channel(RFCOMM).remote != 0) return;
        client = new BluetoothRfcommClient();
        connectToGuest(channel(SDP_CLIENT), 1);
    }

    // Start a guest-facing Wireless iAP RFCOMM channel when a bonded head unit
    // opens a fresh socket on the same virtual ACL link.
    void restartCarPlayClient() throws IOException {
        if (rfcomm == null || audio) return;
        reconnectCarPlay = true;
        advanceCarPlayRestart();
    }

    // Drive CarPlay RFCOMM/SDP teardown and restart to completion regardless of
    // overlapping SDP transactions, pending connections/configs, or crossed disconnects.
    private void advanceCarPlayRestart() throws IOException {
        if (!reconnectCarPlay || rfcomm == null || audio) return;
        Channel sdpClient = channel(SDP_CLIENT);
        Channel serial = channel(RFCOMM);
        if (sdpClient.pending != 0 || sdpClient.closing != 0) return;
        if (sdpClient.remote != 0) {
            sdpClient.closing = nextId();
            signal(6, sdpClient.closing, bytes(sdpClient.remote, sdpClient.remote >> 8, sdpClient.local, 0));
            return;
        }
        if (serial.pending != 0 || serial.closing != 0) return;
        if (serial.remote != 0) {
            rfcomm.close();
            serverChannel = 0;
            serial.closing = nextId();
            signal(6, serial.closing, bytes(serial.remote, serial.remote >> 8, serial.local, 0));
            return;
        }
        reconnectCarPlay = false;
        rfcomm.close();
        serverChannel = 0;
        client = null;
        startCarPlayClient();
    }

    private boolean hasClosingOrRetired() {
        for (Channel ch : channels) {
            if (ch.closing != 0 || ch.retiredClosing != 0) return true;
        }
        return false;
    }

    private int nextId() {
        if (++identifier > 255) identifier = 1;
        return identifier;
    }

    private void connectToGuest(Channel ch, int psm) throws IOException {
        ch.pending = nextId();
        signal(2, ch.pending, bytes(psm,psm >> 8,ch.local,0));
    }

    private void configuration(Channel ch, int remote) throws IOException {
        ch.remote = remote;
        ch.mtu = 672; // L2CAP default
        ch.pending = nextId();
        signal(4, ch.pending, bytes(remote, remote >> 8, 0,0,1,2,MTU,MTU >> 8));
    }

    private void responseFromGuest(int id, byte[] p) throws IOException {
        require(p.length == 8);
        Channel ch = channel(le(p, 2));
        require((ch.local == SDP_CLIENT || ch.local == RFCOMM || ch.local == HEADSET)
                && ch.pending == id && ch.remote == 0);
        int result = le(p, 4);
        if (result == 1) return; // pending
        if (ch.local == HEADSET) guestPsm = 0;
        if (result != 0) {
            ch.pending = 0;
            if (ch.local == RFCOMM) serverChannel = 0;
            if (ch.local == HEADSET) headset.close();
            advanceCarPlayRestart();
            return;
        }
        int remote = le(p, 0);
        require(remote >= 0x40 && le(p, 6) == 0);
        for (Channel other : channels) require(remote != other.remote);
        configuration(ch, remote);
        if (ch.local == HEADSET && headsetGone) headsetClosed();
    }

    private void discoveryResponse(Channel ch, byte[] data) throws IOException {
        int found = client.response(data);
        if (found == 0) {
            send(ch.remote, client.query());
            return;
        }
        ch.closing = nextId();
        signal(6, ch.closing, bytes(ch.remote, ch.remote >> 8, ch.local, 0));
        if (headset != null) {
            if (found > 0) foundPsm = found;
            openGuestControl();
            return;
        }
        Channel serial = channel(RFCOMM);
        if (!reconnectCarPlay && found > 0 && serial.remote == 0 && serial.pending == 0 && serial.closing == 0) {
            serverChannel = found;
            connectToGuest(serial, 3);
        }
    }

    private static final class Channel {
        final int local;
        int remote, pending, mtu, closing, opening;
        int retiredClosing, retiredRemote;
        boolean configured;

        Channel(int local) { this.local = local; }

        boolean ready() { return remote != 0 && configured && pending == 0 && closing == 0 && opening == 0; }
    }

    private static byte[] bytes(int... values) {
        byte[] result = new byte[values.length];
        for (int i = 0; i < values.length; ++i) result[i] = (byte) values[i];
        return result;
    }

    private static int le(byte[] b, int pos) { return (b[pos] & 255) | ((b[pos + 1] & 255) << 8); }
    private static int be(byte[] b, int pos) { return ((b[pos] & 255) << 8) | (b[pos + 1] & 255); }

    private static void require(boolean ok) throws IOException {
        if (!ok) throw new IOException("Invalid Bluetooth audio packet");
    }

    private static byte[] append(byte[] head, byte[] body) {
        byte[] result = Arrays.copyOf(head, head.length + body.length);
        System.arraycopy(body, 0, result, head.length, body.length);
        return result;
    }

    private void send(int cid, byte[] body) throws IOException {
        require(body.length <= HEADSET_MTU);
        output.send(append(bytes(body.length, body.length >> 8, cid, cid >> 8), body));
    }

    private void signal(int code, int id, byte[] params) throws IOException {
        send(1, append(bytes(code, id, params.length, 0), params));
    }

    private Channel channel(int local) throws IOException {
        require(local >= SDP && local - SDP < channels.length);
        return channels[local - SDP];
    }

    void receive(byte[] pdu) throws IOException {
        require(pdu.length >= 4 && pdu.length <= MTU + 4 && le(pdu, 0) == pdu.length - 4);
        int cid = le(pdu, 2);
        if (cid == 1) {
            int pos = 4;
            while (pos < pdu.length) {
                require(pos + 4 <= pdu.length);
                int end = pos + 4 + le(pdu, pos + 2);
                require(end <= pdu.length);
                command(pdu[pos] & 255, pdu[pos + 1] & 255, Arrays.copyOfRange(pdu, pos + 4, end));
                pos = end;
            }
            return;
        }
        Channel ch = channel(cid);
        // Ignore already-in-flight frames on retiring channels (such as the guest's
        // RFCOMM UA or an outstanding SDP reply arriving before code 7) so local teardown
        // never aborts the virtual ACL or replacement session.
        if ((cid == RFCOMM || cid == SDP_CLIENT || cid == HEADSET) && ch.remote != 0 && ch.closing != 0) return;
        require(ch.ready());
        if (cid == MEDIA) media(pdu);
        else {
            byte[] data = Arrays.copyOfRange(pdu, 4, pdu.length);
            if (cid == RFCOMM) rfcomm.receive(data, ch.mtu);
            else if (cid == SDP_CLIENT) discoveryResponse(ch, data);
            else if (cid == HEADSET) headset.send(data);
            else if (cid == VOLUME) {
                byte[] answer = volume.receive(data);
                if (answer != null) send(ch.remote, answer);
            }
            else if (cid == SDP) {
                findGuestControl(); // before the reply that can end the guest's own lookup
                send(ch.remote, service(data, ch.mtu));
            } else send(ch.remote, avdtp(data));
        }
    }

    private void connect(int id, int psm, int remote) throws IOException {
        int result = 0;
        boolean serial = psm == 3 && rfcomm != null;
        boolean toHeadset = psm == HEADSET_PSM && headset != null;
        boolean toVolume = psm == BluetoothVolume.PSM && volume != null;
        Channel ch = channel(psm == 1 ? SDP : serial ? RFCOMM : toHeadset ? HEADSET : toVolume ? VOLUME : opened ? MEDIA : SIGNAL);
        if (psm != 1 && !(audio && psm == 0x19) && !serial && !toHeadset && !toVolume) result = 2; // PSM not supported
        else if (remote < 0x40) result = 6;
        else {
            if (ch.remote != 0 || ch.pending != 0 || (toHeadset && guestPsm != 0)) result = 4;
            for (Channel other : channels) if (other.remote == remote) result = 7;
        }
        if (result == 0 && toHeadset) {
            // Accept only what the headset accepts. Reaching it takes a moment.
            signal(3, id, bytes(ch.local, 0, remote, remote >> 8, 1, 0, 0, 0));
            ch.remote = remote;
            ch.opening = id;
            headset.open();
            return;
        }
        signal(3, id, bytes(result == 0 ? ch.local : 0, 0, remote, remote >> 8, result, 0, 0, 0));
        if (result != 0) return;
        configuration(ch, remote);
    }

    private void command(int code, int id, byte[] p) throws IOException {
        require(id != 0);
        if (code == 10) { // Information Request. Basic mode only.
            require(p.length == 2);
            signal(11, id, le(p, 0) == 2 ? bytes(2,0,0,0,0,0,0,0) : bytes(p[0],p[1],1,0));
        } else if (code == 2) {
            require(p.length == 4);
            connect(id, le(p, 0), le(p, 2));
        } else if (client != null && code == 3) {
            responseFromGuest(id, p);
        } else if ((client != null || reconnectCarPlay || hasClosingOrRetired()) && code == 7) {
            require(p.length == 4);
            int localCid = le(p, 2);
            require(localCid == SDP_CLIENT || localCid == RFCOMM || localCid == HEADSET);
            Channel ch = channel(localCid);
            int remoteCid = le(p, 0);
            if (ch.closing == 0 && ch.retiredClosing == id && ch.retiredRemote == remoteCid) {
                // Late Disconnection Response after a crossed guest Disconnection Request.
                ch.retiredClosing = ch.retiredRemote = 0;
                return;
            }
            require(ch.closing == id && remoteCid == ch.remote);
            if (ch.local == RFCOMM) {
                rfcomm.close();
                serverChannel = 0;
            }
            ch.remote = ch.closing = 0;
            ch.configured = false;
            advanceCarPlayRestart();
        } else if (code == 4 || code == 5 || code == 6) {
            require(p.length >= 4);
            Channel ch = channel(le(p, 0));
            require(ch.remote != 0 && (ch.opening == 0 || code == 6));
            boolean ready = ch.ready();
            if (code == 4) { // Configure Request
                require(le(p, 2) == 0);
                int mtu = ch.mtu;
                for (int i = 4; i < p.length; ) {
                    require(i + 2 <= p.length);
                    int size = p[i + 1] & 255;
                    require(i + 2 + size <= p.length);
                    if (p[i] == 1) {
                        require(size == 2 && le(p, i + 2) >= 96);
                        mtu = le(p, i + 2);
                    } else require(p[i] < 0 || (p[i] == 2 && size == 2));
                    i += 2 + size;
                }
                // PN may already have sized queued RFCOMM frames. Reject
                // a smaller MTU with the previously accepted value.
                if (ch.local == RFCOMM && ch.configured && mtu < ch.mtu) {
                    signal(5, id, bytes(ch.remote, ch.remote >> 8, 0,0,1,0, 1,2,ch.mtu,ch.mtu >> 8));
                    return;
                }
                ch.mtu = mtu;
                ch.configured = true;
                signal(5, id, bytes(ch.remote, ch.remote >> 8, 0,0,0,0));
            } else if (code == 5) {
                require(ch.pending == id && p.length >= 6 && le(p, 2) == 0 && le(p, 4) == 0);
                ch.pending = 0;
            } else {
                require(p.length == 4 && le(p, 2) == ch.remote);
                signal(7, id, p);
                if (ch.closing != 0) {
                    // Remember our in-flight Disconnection Request so its matching code 7 is idempotent.
                    ch.retiredClosing = ch.closing;
                    ch.retiredRemote = ch.remote;
                }
                if (ch.local == RFCOMM) {
                    rfcomm.close();
                    serverChannel = 0;
                    if (!audio) {
                        Channel sdpClient = channel(SDP_CLIENT);
                        if (sdpClient.remote == 0 && sdpClient.pending == 0 && sdpClient.closing == 0)
                            client = null;
                    }
                } else if (ch.local == HEADSET) headset.close();
                else if (ch.local == VOLUME) volume.closed();
                else if (ch.local != SDP && ch.local != SDP_CLIENT) reset();
                ch.remote = ch.pending = ch.closing = ch.opening = 0;
                ch.configured = false;
                advanceCarPlayRestart();
            }
            if (reconnectCarPlay && (ch.local == SDP_CLIENT || ch.local == RFCOMM)) {
                advanceCarPlayRestart();
            } else if (!ready && ch.ready()) {
                if (ch.local == SDP_CLIENT) send(ch.remote, client.query());
                if (ch.local == RFCOMM && serverChannel != 0) rfcomm.initiate(serverChannel, ch.mtu);
            }
        } else if (code == 8 && p.length <= 44) signal(9, id, p);
        else if (code != 1) signal(1, id, bytes(0, 0));
    }

    // Record 0x10001: Audio Sink, AVDTP over L2CAP, Public Browse Group,
    // A2DP profile descriptor, service name and headphone feature.
    private static final byte[] RECORD = bytes(
            9,0,0, 10,0,1,0,1,
            9,0,1, 0x35,3, 0x19,0x11,0x0b,
            9,0,4, 0x35,16, 0x35,6, 0x19,1,0, 9,0,0x19, 0x35,6, 0x19,0,0x19, 9,1,3,
            9,0,5, 0x35,3, 0x19,0x10,2,
            9,0,9, 0x35,8, 0x35,6, 0x19,0x11,0x0d, 9,1,3,
            9,1,0, 0x25,10, 'A','u','d','i','o',' ','S','i','n','k',
            9,3,0x11, 9,0,1);

    // SDP (Bluetooth Core Vol 3 B). The accessory UUID is the service class
    // observed in iOS 24B156's Wireless iAP search. The device role uses a
    // different UUID. Only advertise the accessory end of the connection.
    private static final byte[] ACCESSORY_UUID = bytes(
            0,0,0,0, 0xde,0xca,0xfa,0xde, 0xde,0xca,0xde,0xaf, 0xde,0xca,0xca,0xff);
    private static final byte[][] ACCESSORY = {
            bytes(9,0,0, 10,0,1,0,2),
            append(bytes(9,0,1, 0x35,17,0x1c), ACCESSORY_UUID),
            bytes(9,0,4, 0x35,12, 0x35,3,0x19,1,0, 0x35,5,0x19,0,3,8,1),
            bytes(9,0,5, 0x35,3,0x19,0x10,2),
            bytes(9,1,0, 0x25,12, 'W','i','r','e','l','e','s','s',' ','i','A','P')
    };

    // Control service of Apple and Beats headsets, on a fixed L2CAP channel.
    private static final byte[] CONTROL_UUID = bytes(
            0x74,0xec,0x21,0x72, 0x0b,0xad,0x4d,0x01, 0x8f,0x77,0x99,0x7b, 0x2b,0xe0,0x72,0x2a);
    // The guest's end of the same service, for headsets that connect to it.
    private static final byte[] GUEST_CONTROL_UUID = bytes(
            0x1f,0xf3,0x19,0x36, 0x57,0x2e,0x4b,0x36, 0xa2,0xbf,0xb2,0x40, 0x9b,0x1a,0xa6,0xf4);
    private static final byte[][] CONTROL = {
            bytes(9,0,0, 10,0,1,0,4),
            append(bytes(9,0,1, 0x35,17,0x1c), CONTROL_UUID),
            bytes(9,0,4, 0x35,8, 0x35,6, 0x19,1,0, 9,HEADSET_PSM >> 8,HEADSET_PSM),
            bytes(9,0,5, 0x35,3,0x19,0x10,2)
    };

    // Both ends of AVRCP, as headsets list them. The guest sets the volume of
    // the target. The controller sends no key presses yet.
    private static final byte[] AVRCP = bytes(
            9,0,4, 0x35,16, 0x35,6, 0x19,1,0, 9,0,BluetoothVolume.PSM, 0x35,6, 0x19,0,0x17, 9,1,3);
    private static final byte[] AVRCP_PROFILE = bytes(9,0,9, 0x35,8, 0x35,6, 0x19,0x11,0x0e, 9,1,4);
    private static final byte[][] VOLUME_TARGET = {
            bytes(9,0,0, 10,0,1,0,5),
            bytes(9,0,1, 0x35,3,0x19,0x11,0x0c),
            AVRCP,
            bytes(9,0,5, 0x35,3,0x19,0x10,2),
            AVRCP_PROFILE,
            bytes(9,3,0x11, 9,0,2) // category 2: an amplifier
    };
    private static final byte[][] CONTROLLER = {
            bytes(9,0,0, 10,0,1,0,6),
            bytes(9,0,1, 0x35,6,0x19,0x11,0x0e,0x19,0x11,0x0f),
            AVRCP,
            bytes(9,0,5, 0x35,3,0x19,0x10,2),
            AVRCP_PROFILE,
            bytes(9,3,0x11, 9,0,1) // category 1: a player's keys
    };

    // Apple adds feature lists to the Device ID record. Android parses only the
    // standard attributes, and an L2CAP socket to SDP would replace Android's
    // own SDP callbacks. Most of what a headset can do does not depend on them:
    // 24B156 takes its looks from the model, and Spatial Audio, hearing, EQ and
    // newer features from the headset's own answer on the control channel. The
    // lists hold the basic features below, bit by bit as 24B156 reads them.
    private static final int IN_EAR = 1 << 1, APPLE_AUDIO = 1 << 12, DOUBLE_TAP = 1 << 14, ON_HEAD = 1 << 15,
            NOISE_CONTROL = 1 << 16 | 1 << 17 | 1 << 28, SCALED = 1 << 26, SHARING = 1 << 27, PRESS_AND_HOLD = 1 << 30;
    // In the second list. A model that must support Apple's authentication but
    // does not list it is not genuine for 24B156, which then ignores what the
    // headset reports. With it, iOS asks the headset, and one that cannot
    // answer is still not genuine.
    private static final int AUTHENTICATION = 1 << 12, USB_LOSSLESS = 1 << 25, SCALED_2 = 1 << 27;
    // What AirPods Pro 3 (A3064) answered.
    private static final int PRO_3 = 0x5efb30ff, PRO_3_SECOND = 0x1b7c7c00;

    /** Both lists of an Apple model, or null for one that needs none. */
    private static int[] features(int product) {
        switch (product) {
            case 0x2002: // AirPods
                return new int[]{APPLE_AUDIO | IN_EAR | DOUBLE_TAP, 0};
            case 0x200f: // AirPods 2
                return new int[]{APPLE_AUDIO | IN_EAR | DOUBLE_TAP | SHARING, 0};
            case 0x2013: // AirPods 3
                return new int[]{APPLE_AUDIO | IN_EAR | SHARING | PRESS_AND_HOLD, 0};
            case 0x200e: // AirPods Pro
                return new int[]{APPLE_AUDIO | IN_EAR | SHARING | PRESS_AND_HOLD | NOISE_CONTROL, 0};
            case 0x200a: case 0x201f: // AirPods Max, Lightning and USB-C
                return new int[]{APPLE_AUDIO | ON_HEAD | SHARING | NOISE_CONTROL, 0};
            case 0x2019: // AirPods 4, by the list of the same generation
                return new int[]{PRO_3 & ~NOISE_CONTROL, PRO_3_SECOND};
            case 0x201b: case 0x2014: case 0x2024: // AirPods 4 with ANC, AirPods Pro 2, Lightning and USB-C
            case 0x2027: // AirPods Pro 3
                return new int[]{PRO_3, PRO_3_SECOND};
            case 0x201d: case 0x201e: case 0x2020: case 0x2028: case 0x202d:
            case 0x2030: case 0x2032: case 0x2036: case 0x2037: // others that must authenticate
                return new int[]{APPLE_AUDIO, AUTHENTICATION};
            default:
                return null;
        }
    }

    private static byte[][] identity(int[] id, boolean ownVolume) {
        byte[][] record = standardIdentity(id);
        int[] lists = id[1] == 1 && id[2] == 0x4c ? features(id[3]) : null;
        if (lists == null) return record;
        int first = lists[0], second = lists[1];
        if (ownVolume) {
            // With either of these, 24B156 scales the samples for the headset
            // instead of setting its volume. The volume of this end is Android's.
            first &= ~SCALED;
            second &= ~SCALED_2;
        }
        // This end has no USB, and iOS presents any headset with it as AirPods Max.
        second &= ~USB_LOSSLESS;
        byte[][] all = Arrays.copyOf(record, record.length + 3);
        all[record.length] = bytes(9,0xa0,0, 10,first >> 24,first >> 16,first >> 8,first);
        all[record.length + 1] = bytes(9,0xa0,1, 11,0,0,0,0,second >> 24,second >> 16,second >> 8,second);
        all[record.length + 2] = bytes(9,0xaf,0xff, 9,0,2);
        return all;
    }

    private static byte[][] standardIdentity(int[] id) {
        return new byte[][]{
                bytes(9,0,0, 10,0,1,0,3),
                bytes(9,0,1, 0x35,3,0x19,0x12,0),
                bytes(9,0,5, 0x35,3,0x19,0x10,2),
                bytes(9,2,0, 9,id[0] >> 8,id[0]),
                bytes(9,2,1, 9,id[2] >> 8,id[2]),
                bytes(9,2,2, 9,id[3] >> 8,id[3]),
                bytes(9,2,3, 9,id[4] >> 8,id[4]),
                bytes(9,2,4, 0x28,1),
                bytes(9,2,5, 9,id[1] >> 8,id[1])
        };
    }

    // A search matches a record that holds the UUID anywhere (Core Vol 3 B, 2.6).
    private static boolean contains(byte[][] record, byte[] uuid) {
        if (record == null) return false;
        for (byte[] attribute : record)
            for (int i = 3; i + uuid.length <= attribute.length; ++i)
                if (Arrays.equals(Arrays.copyOfRange(attribute, i, i + uuid.length), uuid)) return true;
        return false;
    }

    // The guest may read just ProtocolDescriptorList instead of all
    // attributes. Match individual uint16 IDs and ordered uint32 ranges.
    private static byte[] select(byte[][] attributes, byte[] request, int start) {
        int end = request.length - 1;
        if (start + 2 >= end || request[start] != 0x35 || (request[start + 1] & 255) != end - start - 2
                || request[end] != 0) return null;
        byte[] record = bytes();
        int previous = -1;
        for (int i = start + 2; i < end; ) {
            int kind = request[i++];
            if ((kind != 9 && kind != 10) || end - i < (kind == 9 ? 2 : 4)) return null;
            int lo = be(request, i), hi = kind == 9 ? lo : be(request, i + 2);
            if (lo <= previous || hi < lo) return null;
            previous = hi;
            i += kind == 9 ? 2 : 4;
            for (byte[] attribute : attributes) {
                int id = be(attribute, 1);
                if (lo <= id && id <= hi) record = append(record, attribute);
            }
        }
        return sequence(record);
    }

    private static byte[] sequence(byte[] data) {
        return append(data.length < 256 ? bytes(0x35, data.length)
                : bytes(0x36, data.length >> 8, data.length), data);
    }

    private static byte[] response(byte[] p, int op, byte[] body) {
        return append(bytes(op, p[1], p[2], body.length >> 8, body.length), body);
    }

    private static byte[] attributes(byte[] p, int op, byte[] list, int limit, int mtu) {
        // Only single-response transactions. Account for the SDP header, byte
        // count and empty continuation state in the peer's L2CAP receive MTU.
        if (list.length > limit || list.length + 8 > mtu) return response(p, 1, bytes(0,6));
        return response(p, op, append(bytes(list.length >> 8, list.length), append(list, bytes(0))));
    }

    private static boolean fullRange(byte[] p, int start) {
        return p.length == start + 8 && p[start] == 0x35 && p[start + 1] == 5 && p[start + 2] == 10
                && be(p, start + 3) == 0 && be(p, start + 5) == 0xffff && p[start + 7] == 0;
    }

    // 24B156 searches for a single UUID, then reads the full attribute
    // range. Also handle the combined search/attribute query for iAP2.
    private byte[] service(byte[] p, int mtu) throws IOException {
        require(p.length >= 5 && be(p, 3) == p.length - 5);
        boolean extra = rfcomm != null || headset != null || volume != null;
        if (p[0] == 4 && p.length >= 11) {
            if (be(p, 9) < 7 || (!extra && be(p, 9) < RECORD.length + 2))
                return response(p, 1, bytes(0,3));
            int handle = be(p, 5) == 1 ? be(p, 7) : 0;
            byte[][] record = handle == 2 && rfcomm != null ? ACCESSORY
                    : volume != null && handle == 5 ? VOLUME_TARGET : volume != null && handle == 6 ? CONTROLLER
                    : headset == null ? null : handle == 3 ? identity : handle == 4 ? CONTROL : null;
            if (record != null) {
                byte[] list = select(record, p, 11);
                return list == null ? response(p, 1, bytes(0,3)) : attributes(p, 5, list, be(p, 9), mtu);
            }
            if (!fullRange(p, 11)) return response(p, 1, bytes(0,3));
            if (handle == 1 && audio) return attributes(p, 5, sequence(RECORD), be(p, 9), mtu);
            return response(p, 1, bytes(0,2)); // invalid handle
        }
        boolean search = p[0] == 2;
        if ((search || (extra && p[0] == 6)) && p.length >= 13 && p[5] == 0x35) {
            int end = 7 + (p[6] & 255);
            boolean audio = false, accessory;
            if (end == 10 && p[7] == 0x19) {
                int uuid = be(p, 8);
                boolean both = uuid == 0x100 || uuid == 0x1002;
                audio = this.audio && (both || uuid == 0x110b || uuid == 0x110d || uuid == 0x19);
                accessory = rfcomm != null && (both || uuid == 3);
            } else if (extra && end == 24 && p.length >= 27 && p[7] == 0x1c) {
                accessory = rfcomm != null && Arrays.equals(Arrays.copyOfRange(p, 8, end), ACCESSORY_UUID);
            } else return response(p, 1, bytes(0,3));
            byte[] uuid = Arrays.copyOfRange(p, 7, end);
            byte[][][] records = {accessory ? ACCESSORY : null, contains(identity, uuid) ? identity : null,
                    headset != null && contains(CONTROL, uuid) ? CONTROL : null,
                    volume != null && contains(VOLUME_TARGET, uuid) ? VOLUME_TARGET : null,
                    volume != null && contains(CONTROLLER, uuid) ? CONTROLLER : null};
            int limit = be(p, end);
            if (search && limit != 0 && p.length == end + 3 && p[end + 2] == 0) {
                byte[] handles = audio ? bytes(0,1,0,1) : bytes();
                for (int i = 0; i < records.length; ++i)
                    if (records[i] != null && handles.length / 4 < limit) handles = append(handles, bytes(0,1,0,i + 2));
                int count = handles.length / 4;
                return response(p, 3, append(bytes(0,count,0,count), append(handles, bytes(0))));
            }
            boolean other = false;
            for (byte[][] record : records) other |= record != null;
            if (!search && limit >= 7 && ((!audio && other) || fullRange(p, end + 2))) {
                byte[] lists = audio ? sequence(RECORD) : bytes();
                for (byte[][] record : records) {
                    if (record == null) continue;
                    byte[] list = select(record, p, end + 2);
                    if (list == null) return response(p, 1, bytes(0,3));
                    lists = append(lists, list);
                }
                return attributes(p, 7, sequence(lists), limit, mtu);
            }
        }
        return response(p, 1, bytes(0,3)); // unsupported request syntax
    }

    private void reset() {
        output.pause();
        configuration = null;
        decoder = null;
        latm = null;
        streaming = opened = false;
    }

    private static final byte[] SBC_CAPABILITIES = bytes(1,0, 7,6,0,0, 0x33,0x15,2,53);
    // MPEG-2 or MPEG-4 AAC LC at 44.1 or 48 kHz, stereo, up to 256 kbit/s, which fits MTU.
    private static final byte[] AAC_CAPABILITIES = bytes(1,0, 7,8,0,2, 0xc0,1,0x84, 0x83,0xe8,0);

    // Set Configuration: media transport and one codec, as offered.
    private static boolean valid(byte[] p) {
        if (p.length < 10 || (p[3] & 3) != 0 || (p[3] & 255) < 4 || (p[3] & 255) >= 252
                || p[4] != 1 || p[5] != 0 || p[6] != 7 || p[7] != p.length - 8 || p[8] != 0) return false;
        if (p[2] == AAC)
            return p.length == 16 && p[9] == 2 && ((p[10] & 255) == 0x80 || p[10] == 0x40)
                    && ((p[11] == 1 && p[12] == 4) || (p[11] == 0 && (p[12] & 255) == 0x84));
        return p.length == 14 && p[9] == 0
                && (p[10] == 0x21 || p[10] == 0x22 || p[10] == 0x11 || p[10] == 0x12)
                && p[11] == 0x15 && p[12] >= 2 && p[13] >= p[12] && p[13] <= 53;
    }

    private byte[] avdtp(byte[] p) throws IOException {
        require(p.length >= 2 && (p[0] & 15) == 0 && (p[1] & 0xc0) == 0);
        int op = p[1];
        byte[] accept = bytes(p[0] | 2, op);
        if (op == 1 && p.length == 2) { // Discover the audio sinks, only one of which plays.
            int used = configuration == null ? 0 : 2;
            return append(accept, aac ? bytes(AAC | used, 8, SBC | used, 8) : bytes(SBC | used, 8));
        }
        if (p.length < 3 || (p[2] != SBC && !(aac && p[2] == AAC))) return bytes(p[0] | 3, op, 0x12);
        if ((op == 2 || op == 12) && p.length == 3)
            return append(accept, p[2] == AAC ? AAC_CAPABILITIES : SBC_CAPABILITIES);
        if (configuration != null && p[2] != endpoint) return bytes(p[0] | 3, op, 0x12);
        if (op == 3 && configuration == null) {
            if (!valid(p)) return bytes(p[0] | 3, op, 7, 0x29);
            endpoint = p[2];
            configuration = Arrays.copyOfRange(p, 4, p.length);
            rate = endpoint == AAC ? (p[11] == 1 ? 44100 : 48000) : (p[10] & 0x20) != 0 ? 44100 : 48000;
        } else if (op == 4 && configuration != null && p.length == 3) {
            return append(accept, configuration);
        } else if (op == 6 && configuration != null && !opened && p.length == 3) {
            opened = true;
        } else if (op == 7 && opened && !streaming && channel(MEDIA).ready() && p.length == 3) {
            if (endpoint == AAC) latm = new BluetoothLatm(rate);
            else {
                peaks = new BluetoothPeaks();
                decoder = new BluetoothSbc(rate, (configuration[6] & 1) != 0, configuration[8], configuration[9]);
            }
            streaming = true;
        } else if (op == 9 && streaming && p.length == 3) {
            streaming = false;
            output.pause();
        } else if ((op == 10 || (op == 8 && opened)) && p.length == 3) {
            reset();
        } else if (op == 7 || op == 9) {
            return bytes(p[0] | 3, op, p[2], 0x31);
        } else return bytes(p[0] | 3, op, 0x31);
        return accept;
    }

    private void media(byte[] p) throws IOException {
        // Four-byte L2CAP header, plain RTP v2 and whole AAC or SBC frames.
        require(streaming && p.length >= 17 && (p[4] & 255) == 0x80);
        if (latm != null) {
            latm.read(p, 16, frame -> output.playAac(rate, frame));
            return;
        }
        require(p[16] > 0 && p[16] <= 15);
        int pos = 17, count = 0;
        for (int i = 0; i < p[16]; ++i) {
            pos = decoder.decode(p, pos, decoded, count);
            require(pos >= 0);
            count += 256;
        }
        require(pos == p.length);
        peaks.play(decoded, pcm, count);
        output.play(rate, pcm, count);
    }
}

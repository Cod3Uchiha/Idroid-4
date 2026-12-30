// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

/**
 * Pure-Java wire codec matching kernel/sms.h for the bidirectional --sms-socket Unix socket.
 * Kept free of Android classes so it can be unit-tested on the host JVM.
 */
final class SmsProtocol {
    static final int MAGIC = 0x4d534449;  // 'IDSM'
    static final int HEADER_BYTES = 32;

    static final int FLAG_SEND_ENABLED = 1 << 0;
    static final int FLAG_RECV_ENABLED = 1 << 1;

    static final int OP_FLAGS = 1;
    static final int OP_OUTBOUND = 2;
    static final int OP_STATUS = 3;
    static final int OP_INBOUND = 4;

    static final int STATUS_NONE = 0;
    static final int STATUS_DISPATCHED = 1;
    static final int STATUS_SENT = 2;
    static final int STATUS_FAILED = 3;

    static final int MAX_ADDRESS = 64;
    static final int MAX_BODY = 2048;

    static final class Frame {
        final int op;
        final long id;
        final long value;
        final int aLen;
        final int bLen;

        Frame(int op, long id, long value, int aLen, int bLen) {
            this.op = op;
            this.id = id;
            this.value = value;
            this.aLen = aLen;
            this.bLen = bLen;
        }
    }

    private SmsProtocol() { }

    static byte[] encode(int op, long id, long value, byte[] a, byte[] b) {
        int aLen = a == null ? 0 : a.length;
        int bLen = b == null ? 0 : b.length;
        if (aLen > MAX_ADDRESS || bLen > MAX_BODY) {
            throw new IllegalArgumentException("SMS frame exceeds bounds");
        }
        ByteBuffer buf = ByteBuffer.allocate(HEADER_BYTES + aLen + bLen).order(ByteOrder.LITTLE_ENDIAN);
        buf.putInt(MAGIC);
        buf.putInt(op);
        buf.putLong(id);
        buf.putLong(value);
        buf.putShort((short) aLen);
        buf.putShort((short) bLen);
        buf.putInt(0);
        if (aLen > 0) buf.put(a);
        if (bLen > 0) buf.put(b);
        return buf.array();
    }

    static Frame decodeHeader(byte[] header) {
        if (header == null || header.length != HEADER_BYTES) return null;
        ByteBuffer buf = ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN);
        int magic = buf.getInt();
        if (magic != MAGIC) return null;
        int op = buf.getInt();
        long id = buf.getLong();
        long value = buf.getLong();
        int aLen = buf.getShort() & 0xffff;
        int bLen = buf.getShort() & 0xffff;
        if (aLen > MAX_ADDRESS || bLen > MAX_BODY) return null;
        return new Frame(op, id, value, aLen, bLen);
    }

    static byte[] truncateUtf8(String s, int maxBytes) {
        if (s == null || s.isEmpty() || maxBytes <= 0) return new byte[0];
        byte[] raw = s.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if (raw.length <= maxBytes) return raw;
        int end = maxBytes;
        while (end > 0 && (raw[end] & 0xc0) == 0x80) end--;
        byte[] out = new byte[end];
        System.arraycopy(raw, 0, out, 0, end);
        return out;
    }
}

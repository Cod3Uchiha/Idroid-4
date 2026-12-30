// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class SmsProtocolTest {
    public static void main(String[] args) {
        byte[] a = "+989123456789".getBytes(StandardCharsets.UTF_8);
        byte[] b = "سلام تست\nخط دوم".getBytes(StandardCharsets.UTF_8);
        byte[] frame = SmsProtocol.encode(SmsProtocol.OP_INBOUND, 42L, 1700000000123L, a, b);
        check(frame.length == SmsProtocol.HEADER_BYTES + a.length + b.length, "frame length");

        byte[] hdr = Arrays.copyOf(frame, SmsProtocol.HEADER_BYTES);
        SmsProtocol.Frame f = SmsProtocol.decodeHeader(hdr);
        check(f != null, "decode header");
        check(f.op == SmsProtocol.OP_INBOUND, "op");
        check(f.id == 42L, "id");
        check(f.value == 1700000000123L, "value");
        check(f.aLen == a.length && f.bLen == b.length, "payload lengths");

        hdr[0] ^= 0xff;
        check(SmsProtocol.decodeHeader(hdr) == null, "bad magic rejected");

        byte[] t = SmsProtocol.truncateUtf8("سلام", 3);
        check(t.length == 2, "utf8 truncation stays on codepoint boundary");
        check("س".equals(new String(t, StandardCharsets.UTF_8)), "utf8 truncated text");

        System.out.println("SmsProtocolTest: ok");
    }

    private static void check(boolean ok, String label) {
        if (!ok) throw new AssertionError(label);
    }
}

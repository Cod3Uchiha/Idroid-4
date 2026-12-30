// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.charset.StandardCharsets;

public final class GuestSmsPayloadTest {
    public static void main(String[] args) {
        check(GuestSmsPayload.isValidSendName("send-1700000000-42-1"), "valid name");
        check(!GuestSmsPayload.isValidSendName(null), "null name");
        check(!GuestSmsPayload.isValidSendName("send-"), "empty suffix");
        check(!GuestSmsPayload.isValidSendName("send-1.part"), "part file");
        check(!GuestSmsPayload.isValidSendName("send-1.sent"), "sent file");
        check(!GuestSmsPayload.isValidSendName("send-1.dispatched"), "dispatched file");
        check(!GuestSmsPayload.isValidSendName("send-1.failed"), "failed file");
        check(!GuestSmsPayload.isValidSendName("send-1.cancelled"), "cancelled file");
        check(!GuestSmsPayload.isExpired(999L, 1000L), "not yet expired");
        check(GuestSmsPayload.isExpired(1000L, 1000L), "expired at deadline");
        check(GuestSmsPayload.isExpired(1500L, 1000L), "expired past deadline");
        check(!GuestSmsPayload.isValidSendName("../send-1"), "traversal");
        check(!GuestSmsPayload.isValidSendName("other-1"), "wrong prefix");

        eq("+989123456789", GuestSmsPayload.normalizeNumber("+98 (912) 345-6789"), "intl formatted");
        eq("09123456789", GuestSmsPayload.normalizeNumber("۰۹۱۲۳۴۵۶۷۸۹"), "persian digits");
        eq("12345", GuestSmsPayload.normalizeNumber("١٢٣٤٥"), "arabic-indic digits");
        eq("911", GuestSmsPayload.normalizeNumber("911"), "short code");
        check(GuestSmsPayload.normalizeNumber("") == null, "empty number");
        check(GuestSmsPayload.normalizeNumber("12+34") == null, "plus in middle");
        check(GuestSmsPayload.normalizeNumber("+12+34") == null, "two pluses");
        check(GuestSmsPayload.normalizeNumber("abc123") == null, "letters");
        check(GuestSmsPayload.normalizeNumber("123456789012345678901") == null, "too long");

        GuestSmsPayload p = GuestSmsPayload.parse("+1 (555) 123-4567\nHello\nWorld!".getBytes(StandardCharsets.UTF_8));
        check(p != null, "multiline parse");
        eq("+15551234567", p.recipient, "parsed recipient");
        eq("Hello\nWorld!", p.body, "parsed body preserves newline");

        GuestSmsPayload fa = GuestSmsPayload.parse("+989120000000\r\nسلام، پیام تست".getBytes(StandardCharsets.UTF_8));
        check(fa != null, "utf8 persian parse");
        eq("+989120000000", fa.recipient, "crlf trimmed from recipient");
        eq("سلام، پیام تست", fa.body, "persian body intact");

        check(GuestSmsPayload.parse(new byte[0]) == null, "empty payload");
        check(GuestSmsPayload.parse("+15551234567".getBytes(StandardCharsets.UTF_8)) == null, "missing newline");
        check(GuestSmsPayload.parse("+15551234567\n   \n".getBytes(StandardCharsets.UTF_8)) == null, "blank body");
        check(GuestSmsPayload.parse("not-a-number\nhello".getBytes(StandardCharsets.UTF_8)) == null, "bad number");
        check(GuestSmsPayload.parse(new byte[GuestSmsPayload.MAX_BYTES + 1]) == null, "oversize");

        System.out.println("GuestSmsPayloadTest: ok");
    }

    private static void check(boolean ok, String label) {
        if (!ok) throw new AssertionError(label);
    }

    private static void eq(String expected, String actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected=" + expected + " actual=" + actual);
        }
    }
}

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
        check(GuestSmsPayload.isStatusReplyName("send-1.sent"), "sent is status reply");
        check(GuestSmsPayload.isStatusReplyName("send-1.dispatched"), "dispatched is status reply");
        check(GuestSmsPayload.isStatusReplyName("send-1.failed"), "failed is status reply");
        check(GuestSmsPayload.isStatusReplyName("send-1.cancelled"), "cancelled is status reply");
        check(!GuestSmsPayload.isStatusReplyName("send-1"), "queued request not status reply");
        check(!GuestSmsPayload.isStatusReplyName("send-1.part"), "part not status reply");
        check(!GuestSmsPayload.isStatusReplyName("other-1.sent"), "wrong prefix not status reply");
        check(GuestSmsPayload.parseCreatedEpochMs("send-1700000000-42-1") == 1_700_000_000_000L,
                "parses filename epoch");
        check(GuestSmsPayload.parseCreatedEpochMs("send-1700000000") == 1_700_000_000_000L,
                "parses bare filename epoch");
        check(GuestSmsPayload.parseCreatedEpochMs("send-1") == -1L, "non-epoch sequence rejected");
        check(GuestSmsPayload.parseCreatedEpochMs("send-abc-42-1") == -1L, "non-digit epoch rejected");
        check(GuestSmsPayload.parseCreatedEpochMs("send-1700000000-42-1.cancelled") == -1L,
                "status reply has no creation epoch");
        check(GuestSmsPayload.parseCreatedEpochMs("send-99999999999999999999-1-1") == -1L,
                "overflow epoch rejected");
        check(GuestSmsPayload.requestCreatedMs("send-1700000000-42-1", 1_700_000_000_999L)
                == 1_700_000_000_000L, "prefers filename epoch over mtime");
        check(GuestSmsPayload.requestCreatedMs("send-1", 1_700_000_000_500L)
                == 1_700_000_000_500L, "falls back to mtime");
        check(GuestSmsPayload.requestCreatedMs("send-1", 0L) == -1L, "missing time rejected");
        // Delayed processing (20 s lag) leaves 25 s of the 45 s budget; approval 42 s later expires.
        long delayedDeadline = GuestSmsPayload.confirmationDeadlineElapsedMs(
                500_000L, 1_700_000_020_500L, 1_700_000_000_000L);
        check(delayedDeadline == 524_500L, "delayed deadline accounts for queue age");
        check(GuestSmsPayload.isExpired(542_000L, delayedDeadline), "late approval after delay rejected");
        // Already past 45 s budget on pickup: expired immediately.
        long staleDeadline = GuestSmsPayload.confirmationDeadlineElapsedMs(
                500_000L, 1_700_000_046_000L, 1_700_000_000_000L);
        check(GuestSmsPayload.isExpired(500_000L, staleDeadline), "stale request expired on pickup");
        // Future clock skew cannot grant more than CONFIRM_TIMEOUT_MS.
        long futureDeadline = GuestSmsPayload.confirmationDeadlineElapsedMs(
                500_000L, 1_700_000_000_000L, 1_700_000_090_000L);
        check(futureDeadline == 500_000L + GuestSmsPayload.CONFIRM_TIMEOUT_MS,
                "future timestamp clamped");
        // Un-timestamped request expires immediately.
        check(GuestSmsPayload.isExpired(500_000L,
                GuestSmsPayload.confirmationDeadlineElapsedMs(500_000L, 1_700_000_000_000L, -1L)),
                "missing timestamp expires immediately");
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

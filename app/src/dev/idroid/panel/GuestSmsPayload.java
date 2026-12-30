// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.charset.StandardCharsets;

/**
 * Pure parser and validator for outbound SMS requests written by guest/sms/Sms.m.
 * Kept free of Android framework classes so it can be unit-tested on the host JVM.
 */
final class GuestSmsPayload {
    static final int MAX_BYTES = 16 * 1024;
    static final int MAX_DIGITS = 20;

    final String recipient;
    final String body;

    GuestSmsPayload(String recipient, String body) {
        this.recipient = recipient;
        this.body = body;
    }

    static final long CONFIRM_TIMEOUT_MS = 45_000L;
    private static final long MIN_EPOCH_SEC = 1_000_000_000L;  // 2001-09-09; filters out non-epoch IDs like "send-1"

    static boolean isExpired(long nowElapsedMs, long deadlineElapsedMs) {
        return nowElapsedMs >= deadlineElapsedMs;
    }

    /** Returns true for Android status reply filenames ("send-….(sent|dispatched|failed|cancelled)"). */
    static boolean isStatusReplyName(String name) {
        return name != null && name.startsWith("send-")
                && (name.endsWith(".sent") || name.endsWith(".dispatched")
                        || name.endsWith(".failed") || name.endsWith(".cancelled"));
    }

    /** Parses the leading Unix epoch seconds from "send-<epochSec>-…" into milliseconds, or -1. */
    static long parseCreatedEpochMs(String name) {
        if (!isValidSendName(name)) return -1L;
        int dash = name.indexOf('-', 5);
        int end = dash > 5 ? dash : name.length();
        if (end <= 5) return -1L;
        long sec = 0;
        for (int i = 5; i < end; i++) {
            char c = name.charAt(i);
            if (c < '0' || c > '9') return -1L;
            if (sec > (Long.MAX_VALUE - 9) / 10) return -1L;
            sec = sec * 10 + (c - '0');
        }
        if (sec < MIN_EPOCH_SEC || sec > Long.MAX_VALUE / 1000L) return -1L;
        return sec * 1000L;
    }

    /** Picks the request creation wall-clock time (ms), preferring the filename's epoch timestamp. */
    static long requestCreatedMs(String name, long fileLastModifiedMs) {
        long fromName = parseCreatedEpochMs(name);
        if (fromName > 0) return fromName;
        return fileLastModifiedMs > 0 ? fileLastModifiedMs : -1L;
    }

    /**
     * Anchors the confirmation deadline on the elapsed-realtime clock relative to when the guest
     * created the request, so delayed worker scheduling cannot push approval past the guest's wait.
     */
    static long confirmationDeadlineElapsedMs(long nowElapsedMs, long nowWallMs, long createdWallMs) {
        if (createdWallMs <= 0) return nowElapsedMs;
        long ageMs = nowWallMs - createdWallMs;
        if (ageMs < 0) ageMs = 0;
        return nowElapsedMs + (CONFIRM_TIMEOUT_MS - ageMs);
    }

    static boolean isValidSendName(String name) {
        if (name == null || !name.startsWith("send-") || name.length() <= 5) return false;
        if (name.endsWith(".part") || isStatusReplyName(name)) return false;
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
            if (!ok) return false;
        }
        return true;
    }

    static String normalizeNumber(String raw) {
        if (raw == null || raw.isEmpty()) return null;
        StringBuilder out = new StringBuilder(raw.length());
        int digits = 0;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c >= '\u0660' && c <= '\u0669') c = (char) ('0' + (c - '\u0660'));
            else if (c >= '\u06F0' && c <= '\u06F9') c = (char) ('0' + (c - '\u06F0'));
            if (c == '+') {
                if (out.length() > 0) return null;
                out.append('+');
            } else if (c >= '0' && c <= '9') {
                if (++digits > MAX_DIGITS) return null;
                out.append(c);
            } else if (c == ' ' || c == '\t' || c == '-' || c == '(' || c == ')' || c == '.'
                    || c == '\u00A0' || c == '\u200E' || c == '\u200F') {
                continue;
            } else {
                return null;
            }
        }
        return digits > 0 ? out.toString() : null;
    }

    static GuestSmsPayload parse(byte[] raw) {
        if (raw == null || raw.length == 0 || raw.length > MAX_BYTES) return null;
        String text = new String(raw, StandardCharsets.UTF_8);
        int nl = text.indexOf('\n');
        if (nl <= 0 || nl + 1 >= text.length()) return null;
        String firstLine = text.substring(0, nl);
        if (firstLine.endsWith("\r")) firstLine = firstLine.substring(0, firstLine.length() - 1);
        String number = normalizeNumber(firstLine);
        if (number == null) return null;
        String body = text.substring(nl + 1);
        if (body.trim().isEmpty()) return null;
        return new GuestSmsPayload(number, body);
    }
}

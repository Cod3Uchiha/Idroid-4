// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Pure-Java formatting helpers for offline Android SMS history import into iOS's sms.db.
 * Kept free of Android framework classes so it can be unit-tested on the host JVM.
 */
final class SmsImportFormat {
    static final long APPLE_EPOCH_MS = 978_307_200_000L;  // 2001-01-01T00:00:00Z in Unix ms

    private static final byte[] ATTRIBUTED_PREFIX = {
            0x04, 0x0b, 's', 't', 'r', 'e', 'a', 'm', 't', 'y', 'p', 'e', 'd',
            (byte) 0x81, (byte) 0xe8, 0x03, (byte) 0x84, 0x01, '@',
            (byte) 0x84, (byte) 0x84, (byte) 0x84, 0x12,
            'N', 'S', 'A', 't', 't', 'r', 'i', 'b', 'u', 't', 'e', 'd', 'S', 't', 'r', 'i', 'n', 'g', 0x00,
            (byte) 0x84, (byte) 0x84, 0x08, 'N', 'S', 'O', 'b', 'j', 'e', 'c', 't', 0x00,
            (byte) 0x85, (byte) 0x92, (byte) 0x84, (byte) 0x84, (byte) 0x84, 0x08,
            'N', 'S', 'S', 't', 'r', 'i', 'n', 'g', 0x01, (byte) 0x94, (byte) 0x84, 0x01, '+'
    };
    private static final byte[] ATTRIBUTED_MID = {
            (byte) 0x86, (byte) 0x84, 0x02, 'i', 'I', 0x01
    };
    private static final byte[] ATTRIBUTED_SUFFIX = {
            (byte) 0x92, (byte) 0x84, (byte) 0x84, (byte) 0x84, 0x0c,
            'N', 'S', 'D', 'i', 'c', 't', 'i', 'o', 'n', 'a', 'r', 'y', 0x00,
            (byte) 0x94, (byte) 0x84, 0x01, 'i', 0x01, (byte) 0x92, (byte) 0x84, (byte) 0x96, (byte) 0x96, 0x1d,
            '_', '_', 'k', 'I', 'M', 'M', 'e', 's', 's', 'a', 'g', 'e', 'P', 'a', 'r', 't',
            'A', 't', 't', 'r', 'i', 'b', 'u', 't', 'e', 'N', 'a', 'm', 'e',
            (byte) 0x86, (byte) 0x92, (byte) 0x84, (byte) 0x84, (byte) 0x84, 0x08,
            'N', 'S', 'N', 'u', 'm', 'b', 'e', 'r', 0x00,
            (byte) 0x84, (byte) 0x84, 0x07, 'N', 'S', 'V', 'a', 'l', 'u', 'e', 0x00,
            (byte) 0x94, (byte) 0x84, 0x01, '*', (byte) 0x84, (byte) 0x99, (byte) 0x99, 0x00,
            (byte) 0x86, (byte) 0x86, (byte) 0x86
    };

    private SmsImportFormat() { }

    static long appleDateNanos(long unixMs) {
        return (unixMs - APPLE_EPOCH_MS) * 1_000_000L;
    }

    /** Normalizes phone numbers while keeping alphanumeric sender IDs (banks/services). */
    static String normalizeAddress(String raw) {
        if (raw == null) return null;
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) return null;
        boolean hasLetter = false;
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
                hasLetter = true;
                break;
            }
        }
        if (hasLetter) return trimmed;
        String phone = normalizePhoneNumber(trimmed);
        return phone != null ? phone : trimmed;
    }

    private static String normalizePhoneNumber(String raw) {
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
                if (++digits > 20) return null;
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

    static String deterministicGuid(String address, long dateMs, boolean fromMe, String body) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(address.getBytes(StandardCharsets.UTF_8));
            md.update((byte) 0);
            md.update(Long.toString(dateMs).getBytes(StandardCharsets.UTF_8));
            md.update((byte) 0);
            md.update((byte) (fromMe ? '1' : '0'));
            md.update((byte) 0);
            md.update(body.getBytes(StandardCharsets.UTF_8));
            byte[] h = md.digest();
            StringBuilder hex = new StringBuilder("android-sms-");
            for (int i = 0; i < 16; i++) {
                hex.append(String.format("%02x", h[i] & 0xff));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 missing", e);
        }
    }

    /** Encodes a plain-text message as an NSAttributedString typedstream blob for iOS Messages. */
    static byte[] encodeAttributedBody(String text) {
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        int utf16Len = text.length();
        ByteArrayOutputStream out = new ByteArrayOutputStream(
                ATTRIBUTED_PREFIX.length + 5 + utf8.length + ATTRIBUTED_MID.length + 5 + ATTRIBUTED_SUFFIX.length);
        out.write(ATTRIBUTED_PREFIX, 0, ATTRIBUTED_PREFIX.length);
        writeVarInt(out, utf8.length);
        out.write(utf8, 0, utf8.length);
        out.write(ATTRIBUTED_MID, 0, ATTRIBUTED_MID.length);
        writeVarInt(out, utf16Len);
        out.write(ATTRIBUTED_SUFFIX, 0, ATTRIBUTED_SUFFIX.length);
        return out.toByteArray();
    }

    private static void writeVarInt(ByteArrayOutputStream out, int value) {
        if (value < 0x80) {
            out.write(value);
        } else if (value <= 0xFFFF) {
            out.write(0x81);
            out.write(value & 0xFF);
            out.write((value >>> 8) & 0xFF);
        } else {
            out.write(0x82);
            out.write(value & 0xFF);
            out.write((value >>> 8) & 0xFF);
            out.write((value >>> 16) & 0xFF);
            out.write((value >>> 24) & 0xFF);
        }
    }
}

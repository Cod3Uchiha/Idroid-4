// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Pure-Java helpers for ContactsSync, kept free of Android imports so host JVM tests cover them. */
final class ContactsFormatting {
    private ContactsFormatting() { }

    static String phoneType(String data2) {
        if ("1".equals(data2)) return "home";
        if ("2".equals(data2)) return "mobile";
        if ("3".equals(data2)) return "work";
        return "main";
    }

    static String emailType(String data2) {
        if ("1".equals(data2)) return "home";
        if ("2".equals(data2)) return "work";
        return "other";
    }

    static String postalType(String data2) {
        return "2".equals(data2) ? "work" : "home";
    }

    static String phoneNormKey(String num) {
        if (num == null) return "";
        StringBuilder digits = new StringBuilder();
        for (int i = 0; i < num.length(); i++) {
            char ch = num.charAt(i);
            if (ch >= '0' && ch <= '9') digits.append(ch);
        }
        int len = digits.length();
        return len >= 9 ? digits.substring(len - 9) : digits.toString();
    }

    static boolean isValidBirthday(String bday) {
        if (bday == null || bday.isEmpty()) return false;
        if (bday.startsWith("--")) {
            String[] parts = bday.substring(2).split("-", -1);
            if (parts.length != 2) return false;
            int m = parsePositiveInt(parts[0]);
            int d = parsePositiveInt(parts[1]);
            return m >= 1 && m <= 12 && d >= 1 && d <= 31;
        }
        String[] parts = bday.split("-", -1);
        if (parts.length != 3) return false;
        int y = parsePositiveInt(parts[0]);
        int m = parsePositiveInt(parts[1]);
        int d = parsePositiveInt(parts[2]);
        return y >= 1900 && m >= 1 && m <= 12 && d >= 1 && d <= 31;
    }

    private static int parsePositiveInt(String s) {
        if (s == null || s.isEmpty()) return -1;
        int v = 0;
        for (int i = 0; i < s.length(); i++) {
            char ch = s.charAt(i);
            if (ch < '0' || ch > '9') return -1;
            if (v > 100000) return -1;
            v = v * 10 + (ch - '0');
        }
        return v;
    }

    static String trimOrEmpty(String s) {
        return s == null ? "" : s.trim();
    }

    static String sha256Hex(String input) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest(input.getBytes(StandardCharsets.UTF_8));
            char[] hex = "0123456789abcdef".toCharArray();
            char[] out = new char[dig.length * 2];
            for (int i = 0; i < dig.length; i++) {
                int v = dig[i] & 0xFF;
                out[i * 2] = hex[v >>> 4];
                out[i * 2 + 1] = hex[v & 0x0F];
            }
            return new String(out);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /** Order-insensitive aggregate metadata stamp for fast no-change checks. */
    static final class StampBuilder {
        private long count, maxUpdated, idSum, idXor, photoSum, photoXor;

        void add(long id, long updated, long photoId) {
            count++;
            if (updated > maxUpdated) maxUpdated = updated;
            idXor ^= id * 0x9E3779B97F4A7C15L;
            idSum += id;
            photoXor ^= (id ^ (photoId << 17)) * 0xBF58476D1CE4E5B9L;
            photoSum += photoId;
        }

        String build() {
            return count + ":" + maxUpdated + ":" + idSum + ":" + idXor + ":" + photoSum + ":" + photoXor;
        }
    }
}

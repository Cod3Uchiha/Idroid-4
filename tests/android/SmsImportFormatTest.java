// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.nio.charset.StandardCharsets;

public final class SmsImportFormatTest {
    public static void main(String[] args) {
        eqLong(0L, SmsImportFormat.appleDateNanos(978_307_200_000L), "apple epoch");
        eqLong(1_000_000_000L, SmsImportFormat.appleDateNanos(978_307_201_000L), "+1s nanos");

        eq("+989123456789", SmsImportFormat.normalizeAddress("+98 (912) 345-6789"), "phone normalized");
        eq("BankAlert", SmsImportFormat.normalizeAddress(" BankAlert "), "alphanumeric sender preserved");
        check(SmsImportFormat.normalizeAddress("   ") == null, "blank address rejected");

        String g1 = SmsImportFormat.deterministicGuid("+989120000000", 1700000000000L, false, "سلام");
        String g2 = SmsImportFormat.deterministicGuid("+989120000000", 1700000000000L, false, "سلام");
        String g3 = SmsImportFormat.deterministicGuid("+989120000000", 1700000000000L, true, "سلام");
        eq(g1, g2, "guid deterministic");
        check(!g1.equals(g3), "guid differs by direction");
        check(g1.startsWith("android-sms-") && g1.length() == 44, "guid format");

        byte[] ascii = SmsImportFormat.encodeAttributedBody("Test reply");
        check(ascii.length == 185, "ascii blob length matches observed iOS typedstream: " + ascii.length);
        check(contains(ascii, "Test reply".getBytes(StandardCharsets.UTF_8)), "ascii contains text");

        String fa = "سلام، این یه پیام تستیه";
        byte[] faBlob = SmsImportFormat.encodeAttributedBody(fa);
        check(faBlob.length == 217, "persian blob length matches observed iOS typedstream: " + faBlob.length);
        check(contains(faBlob, fa.getBytes(StandardCharsets.UTF_8)), "persian contains utf8");

        StringBuilder longSb = new StringBuilder();
        for (int i = 0; i < 200; i++) longSb.append('a');
        byte[] longBlob = SmsImportFormat.encodeAttributedBody(longSb.toString());
        check(contains(longBlob, new byte[] {(byte) 0x81, (byte) 200, 0x00}), "varint uint16 encoding");

        System.out.println("SmsImportFormatTest: ok");
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) continue outer;
            }
            return true;
        }
        return false;
    }

    private static void check(boolean ok, String label) {
        if (!ok) throw new AssertionError(label);
    }

    private static void eq(String expected, String actual, String label) {
        if (!expected.equals(actual)) {
            throw new AssertionError(label + ": expected=" + expected + " actual=" + actual);
        }
    }

    private static void eqLong(long expected, long actual, String label) {
        if (expected != actual) {
            throw new AssertionError(label + ": expected=" + expected + " actual=" + actual);
        }
    }
}

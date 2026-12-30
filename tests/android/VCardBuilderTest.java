// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.Arrays;
import java.util.Collections;

public final class VCardBuilderTest {
    public static void main(String[] args) {
        eq("a\\\\b\\;c\\,d\\ne\\nf", VCardBuilder.escape("a\\b;c,d\r\ne\nf"), "escape special chars");
        eq("", VCardBuilder.escape(null), "escape null");

        VCardBuilder.Contact c1 = new VCardBuilder.Contact(
                "علی رضایی", "رضایی", "علی", "", "", "",
                Arrays.asList("+989123456789", "021-12345678"),
                Collections.singletonList("ali@example.com"));
        VCardBuilder.Contact empty = new VCardBuilder.Contact(
                "   ", "", "", "", "", "",
                Collections.emptyList(), Collections.emptyList());
        String vcf = VCardBuilder.build(Arrays.asList(c1, empty));
        check(vcf.contains("BEGIN:VCARD\r\nVERSION:3.0\r\n"), "header");
        check(vcf.contains("N:رضایی;علی;;;\r\n"), "structured name");
        check(vcf.contains("FN:علی رضایی\r\n"), "display name");
        check(vcf.contains("TEL;TYPE=CELL:+989123456789\r\n"), "first phone");
        check(vcf.contains("TEL;TYPE=CELL:021-12345678\r\n"), "second phone");
        check(vcf.contains("EMAIL;TYPE=INTERNET:ali@example.com\r\n"), "email");
        check(vcf.endsWith("END:VCARD\r\n"), "footer");
        check(vcf.indexOf("BEGIN:VCARD") == vcf.lastIndexOf("BEGIN:VCARD"), "empty contact skipped");

        System.out.println("VCardBuilderTest: ok");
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

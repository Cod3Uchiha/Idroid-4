// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

final class ContactsSyncTest {
    private static void eq(Object got, Object want, String label) {
        if (want == null ? got != null : !want.equals(got)) {
            throw new AssertionError(label + ": got " + got + ", want " + want);
        }
    }

    public static void main(String[] args) {
        eq(ContactsFormatting.phoneNormKey("+33 6 12 34 56 78"), "612345678", "phone FR intl");
        eq(ContactsFormatting.phoneNormKey("06.12.34.56.78"), "612345678", "phone FR local");
        eq(ContactsFormatting.phoneNormKey("12345"), "12345", "phone short");
        eq(ContactsFormatting.phoneNormKey(""), "", "phone empty");
        eq(ContactsFormatting.phoneNormKey(null), "", "phone null");

        eq(ContactsFormatting.phoneType("1"), "home", "phone type home");
        eq(ContactsFormatting.phoneType("2"), "mobile", "phone type mobile");
        eq(ContactsFormatting.phoneType("3"), "work", "phone type work");
        eq(ContactsFormatting.phoneType("7"), "main", "phone type default");

        eq(ContactsFormatting.emailType("1"), "home", "email type home");
        eq(ContactsFormatting.emailType("2"), "work", "email type work");
        eq(ContactsFormatting.emailType("3"), "other", "email type other");

        eq(ContactsFormatting.postalType("2"), "work", "postal type work");
        eq(ContactsFormatting.postalType("1"), "home", "postal type home");

        eq(ContactsFormatting.isValidBirthday("1995-03-25"), true, "bday full valid");
        eq(ContactsFormatting.isValidBirthday("--03-25"), true, "bday yearless valid");
        eq(ContactsFormatting.isValidBirthday("1899-01-01"), false, "bday too old");
        eq(ContactsFormatting.isValidBirthday("2000-13-01"), false, "bday bad month");
        eq(ContactsFormatting.isValidBirthday("--02-32"), false, "bday bad day");
        eq(ContactsFormatting.isValidBirthday("not-a-date"), false, "bday garbage");
        eq(ContactsFormatting.isValidBirthday(""), false, "bday empty");

        eq(ContactsFormatting.trimOrEmpty("  hi  "), "hi", "trim");
        eq(ContactsFormatting.trimOrEmpty(null), "", "trim null");

        eq(ContactsFormatting.sha256Hex(""),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "sha256 empty");

        ContactsFormatting.StampBuilder a = new ContactsFormatting.StampBuilder();
        a.add(1, 100, 10);
        a.add(2, 200, 20);
        ContactsFormatting.StampBuilder b = new ContactsFormatting.StampBuilder();
        b.add(2, 200, 20);
        b.add(1, 100, 10);
        eq(a.build(), b.build(), "stamp order-independent");

        ContactsFormatting.StampBuilder c = new ContactsFormatting.StampBuilder();
        c.add(1, 100, 10);
        c.add(2, 200, 21);
        if (a.build().equals(c.build())) {
            throw new AssertionError("stamp must change when photoId changes");
        }

        System.out.println("ContactsSyncTest OK");
    }
}

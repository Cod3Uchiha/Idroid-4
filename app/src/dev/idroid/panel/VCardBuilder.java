// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.util.List;

/**
 * Pure-Java vCard 3.0 builder for exporting Android contacts to iOS's Contacts app.
 * Kept free of Android framework classes so it can be unit-tested on the host JVM.
 */
final class VCardBuilder {
    static final class Contact {
        final String displayName;
        final String familyName;
        final String givenName;
        final String middleName;
        final String prefix;
        final String suffix;
        final List<String> phones;
        final List<String> emails;

        Contact(String displayName, String familyName, String givenName, String middleName,
                String prefix, String suffix, List<String> phones, List<String> emails) {
            this.displayName = displayName;
            this.familyName = familyName;
            this.givenName = givenName;
            this.middleName = middleName;
            this.prefix = prefix;
            this.suffix = suffix;
            this.phones = phones;
            this.emails = emails;
        }
    }

    private VCardBuilder() { }

    static String escape(String value) {
        if (value == null || value.isEmpty()) return "";
        StringBuilder out = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case ';': out.append("\\;"); break;
                case ',': out.append("\\,"); break;
                case '\r':
                    if (i + 1 < value.length() && value.charAt(i + 1) == '\n') i++;
                    out.append("\\n");
                    break;
                case '\n': out.append("\\n"); break;
                default: out.append(c); break;
            }
        }
        return out.toString();
    }

    static String build(List<Contact> contacts) {
        StringBuilder sb = new StringBuilder();
        if (contacts == null) return "";
        for (Contact c : contacts) {
            if (c == null) continue;
            boolean hasPhone = c.phones != null && !c.phones.isEmpty();
            boolean hasEmail = c.emails != null && !c.emails.isEmpty();
            String fn = c.displayName == null ? "" : c.displayName.trim();
            if (fn.isEmpty()) {
                if (hasPhone) fn = c.phones.get(0).trim();
                else if (hasEmail) fn = c.emails.get(0).trim();
            }
            if (fn.isEmpty() && !hasPhone && !hasEmail) continue;

            sb.append("BEGIN:VCARD\r\n");
            sb.append("VERSION:3.0\r\n");
            sb.append("N:").append(escape(c.familyName)).append(';')
                    .append(escape(c.givenName)).append(';')
                    .append(escape(c.middleName)).append(';')
                    .append(escape(c.prefix)).append(';')
                    .append(escape(c.suffix)).append("\r\n");
            sb.append("FN:").append(escape(fn)).append("\r\n");
            if (c.phones != null) {
                for (String p : c.phones) {
                    if (p == null) continue;
                    String trimmed = p.trim();
                    if (!trimmed.isEmpty()) {
                        sb.append("TEL;TYPE=CELL:").append(trimmed.replace('\r', ' ').replace('\n', ' '))
                                .append("\r\n");
                    }
                }
            }
            if (c.emails != null) {
                for (String e : c.emails) {
                    if (e == null) continue;
                    String trimmed = e.trim();
                    if (!trimmed.isEmpty()) {
                        sb.append("EMAIL;TYPE=INTERNET:").append(trimmed.replace('\r', ' ').replace('\n', ' '))
                                .append("\r\n");
                    }
                }
            }
            sb.append("END:VCARD\r\n");
        }
        return sb.toString();
    }
}

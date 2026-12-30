// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** Pure-Java helpers for ContactsSync, kept free of Android imports so host JVM tests cover them. */
final class ContactsFormatting {
    static final int MAX_FRAME_BYTES = 4 * 1024 * 1024;
    static final int STREAM_BATCH_SIZE = 25;
    static final String PENDING_HASH = "pending";

    interface ConsentCheck {
        boolean isActive();
    }

    static final class PrepareState {
        boolean containerPersisted;
        boolean mapPersisted;
        boolean stampInvalidated;

        PrepareState(boolean containerPersisted, boolean mapPersisted, boolean stampInvalidated) {
            this.containerPersisted = containerPersisted;
            this.mapPersisted = mapPersisted;
            this.stampInvalidated = stampInvalidated;
        }
    }

    interface DurableOps {
        void chmod0700(File dir) throws IOException;
        void chmod0600(File file) throws IOException;
        void rename(File from, File to) throws IOException;
        void fsyncDir(File dir) throws IOException;
    }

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

    /**
     * Produces a consistent full-digit deduplication key for a phone number.
     * Prefers Android's E.164 normalized number when available, but strips non-digits (including
     * '+') in both branches so normalized and unnormalized forms of the same international number
     * always collapse together while distinct area codes remain separate.
     */
    static String phoneNormKey(String rawNumber, String normalizedE164) {
        String source = trimOrEmpty(normalizedE164);
        if (source.isEmpty()) source = trimOrEmpty(rawNumber);
        if (source.isEmpty()) return "";
        StringBuilder digits = new StringBuilder(source.length());
        for (int i = 0; i < source.length(); i++) {
            char ch = source.charAt(i);
            if (ch >= '0' && ch <= '9') digits.append(ch);
        }
        return digits.toString();
    }

    static boolean isLeapYear(int year) {
        return (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    }

    static int daysInMonth(int year, int month) {
        switch (month) {
            case 1: case 3: case 5: case 7: case 8: case 10: case 12:
                return 31;
            case 4: case 6: case 9: case 11:
                return 30;
            case 2:
                return isLeapYear(year) ? 29 : 28;
            default:
                return 0;
        }
    }

    /** Validates YYYY-MM-DD against the Gregorian calendar, and --MM-DD against a leap year. */
    static boolean isValidBirthday(String bday) {
        if (bday == null || bday.isEmpty()) return false;
        if (bday.startsWith("--")) {
            String[] parts = bday.substring(2).split("-", -1);
            if (parts.length != 2) return false;
            int m = parsePositiveInt(parts[0]);
            int d = parsePositiveInt(parts[1]);
            int max = daysInMonth(2000, m);
            return max > 0 && d >= 1 && d <= max;
        }
        String[] parts = bday.split("-", -1);
        if (parts.length != 3) return false;
        int y = parsePositiveInt(parts[0]);
        int m = parsePositiveInt(parts[1]);
        int d = parsePositiveInt(parts[2]);
        if (y < 1900 || y > 9999) return false;
        int max = daysInMonth(y, m);
        return max > 0 && d >= 1 && d <= max;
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

    static boolean isValidAndroidId(String id) {
        if (id == null || id.isEmpty() || id.length() > 20) return false;
        for (int i = 0; i < id.length(); i++) {
            char ch = id.charAt(i);
            if (ch < '0' || ch > '9') return false;
        }
        return true;
    }

    static boolean isValidContactHash(String hash) {
        if (hash == null || hash.length() != 64) return false;
        for (int i = 0; i < hash.length(); i++) {
            char ch = hash.charAt(i);
            boolean digit = ch >= '0' && ch <= '9';
            boolean lowerHex = ch >= 'a' && ch <= 'f';
            if (!digit && !lowerHex) return false;
        }
        return true;
    }

    static boolean isValidOwnershipHash(String hash) {
        return PENDING_HASH.equals(hash) || isValidContactHash(hash);
    }

    static boolean isValidOwnershipEntry(String aid, String cnId, String hash) {
        return isValidAndroidId(aid)
                && cnId != null && !cnId.isEmpty()
                && isValidOwnershipHash(hash);
    }

    /** Writes target atomically with 0700/0600 modes, file sync, rename, and parent dir fsync. */
    static void writeAtomicDurable(File target, byte[] data, DurableOps ops) throws IOException {
        if (target == null || data == null || ops == null) {
            throw new IOException("invalid durable write arguments");
        }
        File parent = target.getParentFile();
        if (parent == null) {
            throw new IOException("target has no parent directory");
        }
        if (!parent.isDirectory() && !parent.mkdirs()) {
            throw new IOException("cannot create state directory");
        }
        ops.chmod0700(parent);
        File tmp = new File(parent, target.getName() + ".tmp");
        boolean renamed = false;
        try {
            try (FileOutputStream fos = new FileOutputStream(tmp)) {
                ops.chmod0600(tmp);
                fos.write(data);
                fos.getFD().sync();
            }
            ops.rename(tmp, target);
            renamed = true;
            ops.fsyncDir(parent);
        } catch (IOException e) {
            if (!renamed) tmp.delete();
            throw e;
        } catch (RuntimeException e) {
            if (!renamed) tmp.delete();
            throw new IOException("durable write failed", e);
        }
    }

    /** Removes target if present and fsyncs its parent directory so the invalidation persists. */
    static void invalidateFileDurable(File target, DurableOps ops) throws IOException {
        if (target == null || ops == null) {
            throw new IOException("invalid durable invalidate arguments");
        }
        if (target.exists() && !target.delete() && target.exists()) {
            throw new IOException("cannot remove " + target.getName());
        }
        File parent = target.getParentFile();
        if (parent != null && parent.isDirectory()) {
            ops.fsyncDir(parent);
        }
    }

    /** Returns true when a completed contact should emit batch_end before the next contact begins. */
    static boolean shouldEmitBatchEnd(int batchCount, boolean hasMoreContacts) {
        return hasMoreContacts && batchCount >= STREAM_BATCH_SIZE;
    }

    /** Returns true only when a Cursor consumed every expected row and reached after-last. */
    static boolean isCursorExhausted(int expectedRows, int rowsRead, boolean afterLast) {
        return expectedRows >= 0 && rowsRead == expectedRows && (expectedRows == 0 || afterLast);
    }

    /**
     * Moves contacts-sync state (and socket) to trash ONLY when the guest root was already removed.
     * When root survives a failed deletion, ownership records must stay intact so reopening the
     * guest does not import duplicates.
     */
    static boolean moveStateToTrash(boolean rootRemoved, File home, File trash,
                                    String model, String stateDirName, String socketName) {
        if (!rootRemoved) return true;
        boolean moved = true;
        for (String name : new String[] {stateDirName, socketName}) {
            File f = new File(home, name);
            if (!f.exists()) continue;
            File to = new File(trash, model + "-" + name + "-" + System.nanoTime());
            if (!f.renameTo(to)) moved = false;
        }
        return moved;
    }

    /**
     * Checks live consent, durably invalidates applied.stamp before the first mutation, persists
     * pending ownership state BEFORE updating container.id (so an interrupted container replacement
     * can never pair the new container ID with the old ownership map), then rechecks live consent
     * immediately before returning true so an opt-out during checkpoint I/O cannot authorize a save.
     */
    static boolean executePrepareCommit(ConsentCheck consent,
                                        PrepareState state,
                                        File containerFile,
                                        String containerId,
                                        File mapFile,
                                        File stampFile,
                                        byte[] mapBytesOrNull,
                                        DurableOps ops) throws IOException {
        if (!consent.isActive()) return false;
        if (!state.stampInvalidated) {
            invalidateFileDurable(stampFile, ops);
            state.stampInvalidated = true;
        }
        if (mapBytesOrNull != null) {
            writeAtomicDurable(mapFile, mapBytesOrNull, ops);
            state.mapPersisted = true;
        }
        if (!state.containerPersisted) {
            writeAtomicDurable(containerFile, containerId.getBytes(StandardCharsets.UTF_8), ops);
            state.containerPersisted = true;
        }
        return consent.isActive();
    }

    static void writeFrame(DataOutputStream out, String json) throws IOException {
        byte[] bytes = json.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_FRAME_BYTES) {
            throw new IOException("frame exceeds limit: " + bytes.length);
        }
        out.writeInt(bytes.length);
        out.write(bytes);
        out.flush();
    }

    static String readFrame(DataInputStream in) throws IOException {
        int len;
        try {
            len = in.readInt();
        } catch (EOFException e) {
            return null;
        }
        if (len < 1 || len > MAX_FRAME_BYTES) {
            throw new IOException("invalid frame length: " + len);
        }
        byte[] bytes = new byte[len];
        in.readFully(bytes);
        return new String(bytes, StandardCharsets.UTF_8);
    }

    /** Order-insensitive aggregate metadata stamp mixing every contact's ID, update time and photo ID. */
    static final class StampBuilder {
        private long count, maxUpdated, updatedSum, updatedXor, idSum, idXor, photoSum, photoXor;

        void add(long id, long updated, long photoId) {
            count++;
            if (updated > maxUpdated) maxUpdated = updated;
            updatedSum += updated;
            updatedXor ^= (id ^ (updated * 0x9E3779B97F4A7C15L)) * 0x94D049BB133111EBL;
            idXor ^= id * 0x9E3779B97F4A7C15L;
            idSum += id;
            photoXor ^= (id ^ (photoId << 17)) * 0xBF58476D1CE4E5B9L;
            photoSum += photoId;
        }

        String build() {
            return count + ":" + maxUpdated + ":" + updatedSum + ":" + updatedXor
                    + ":" + idSum + ":" + idXor + ":" + photoSum + ":" + photoXor;
        }
    }
}

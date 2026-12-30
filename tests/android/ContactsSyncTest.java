// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PipedInputStream;
import java.io.PipedOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

final class ContactsSyncTest {
    private static void eq(Object got, Object want, String label) {
        if (want == null ? got != null : !want.equals(got)) {
            throw new AssertionError(label + ": got " + got + ", want " + want);
        }
    }

    public static void main(String[] args) throws IOException {
        // Consistent full-digit key across normalized and raw representations.
        eq(ContactsFormatting.phoneNormKey("06 12 34 56 78", "+33612345678"), "33612345678", "phone E164 digits");
        eq(ContactsFormatting.phoneNormKey("+33 6 12 34 56 78", ""), "33612345678", "phone raw intl digits");
        eq(ContactsFormatting.phoneNormKey("+33 6 12 34 56 78", "+33612345678"),
                ContactsFormatting.phoneNormKey("+33 6 12 34 56 78", null),
                "mixed normalized and raw phone collapse");

        // Distinct area codes sharing a 9-digit suffix must NOT collide without E.164.
        String k1 = ContactsFormatting.phoneNormKey("+1 212 555 0100", "");
        String k2 = ContactsFormatting.phoneNormKey("+1 612 555 0100", "");
        eq(k1, "12125550100", "phone full digits 212");
        eq(k2, "16125550100", "phone full digits 612");
        if (k1.equals(k2)) {
            throw new AssertionError("distinct area codes must not collapse");
        }
        eq(ContactsFormatting.phoneNormKey("12345", null), "12345", "phone short");
        eq(ContactsFormatting.phoneNormKey("", ""), "", "phone empty");
        eq(ContactsFormatting.phoneNormKey(null, null), "", "phone null");

        eq(ContactsFormatting.phoneType("1"), "home", "phone type home");
        eq(ContactsFormatting.phoneType("2"), "mobile", "phone type mobile");
        eq(ContactsFormatting.phoneType("3"), "work", "phone type work");
        eq(ContactsFormatting.phoneType("7"), "main", "phone type default");

        eq(ContactsFormatting.emailType("1"), "home", "email type home");
        eq(ContactsFormatting.emailType("2"), "work", "email type work");
        eq(ContactsFormatting.emailType("3"), "other", "email type other");

        eq(ContactsFormatting.postalType("2"), "work", "postal type work");
        eq(ContactsFormatting.postalType("1"), "home", "postal type home");

        // Strict Gregorian birthday validation (including leap years).
        eq(ContactsFormatting.isValidBirthday("1995-03-25"), true, "bday full valid");
        eq(ContactsFormatting.isValidBirthday("2024-02-29"), true, "bday leap day valid");
        eq(ContactsFormatting.isValidBirthday("2023-02-29"), false, "bday non-leap Feb 29 invalid");
        eq(ContactsFormatting.isValidBirthday("1900-02-29"), false, "bday century non-leap invalid");
        eq(ContactsFormatting.isValidBirthday("2000-02-29"), true, "bday 400-year leap valid");
        eq(ContactsFormatting.isValidBirthday("2024-04-31"), false, "bday April 31 invalid");
        eq(ContactsFormatting.isValidBirthday("--02-29"), true, "bday yearless Feb 29 valid");
        eq(ContactsFormatting.isValidBirthday("--02-30"), false, "bday yearless Feb 30 invalid");
        eq(ContactsFormatting.isValidBirthday("--04-31"), false, "bday yearless Apr 31 invalid");
        eq(ContactsFormatting.isValidBirthday("1899-01-01"), false, "bday too old");
        eq(ContactsFormatting.isValidBirthday("2000-13-01"), false, "bday bad month");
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

        // Changing a non-maximum timestamp while maxUpdated stays fixed must change the stamp.
        ContactsFormatting.StampBuilder d = new ContactsFormatting.StampBuilder();
        d.add(1, 150, 10);
        d.add(2, 200, 20);
        if (a.build().equals(d.build())) {
            throw new AssertionError("stamp must change when non-maximum timestamp changes");
        }

        // Frame round-trip and EOF / oversized rejection.
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        ContactsFormatting.writeFrame(dos, "{\"type\":\"begin\",\"stamp\":\"abc\"}");
        DataInputStream dis = new DataInputStream(new ByteArrayInputStream(baos.toByteArray()));
        eq(ContactsFormatting.readFrame(dis), "{\"type\":\"begin\",\"stamp\":\"abc\"}", "frame round-trip");
        eq(ContactsFormatting.readFrame(dis), null, "frame EOF returns null");

        ByteArrayOutputStream badBaos = new ByteArrayOutputStream();
        DataOutputStream badDos = new DataOutputStream(badBaos);
        badDos.writeInt(ContactsFormatting.MAX_FRAME_BYTES + 1);
        boolean rejected = false;
        try {
            ContactsFormatting.readFrame(new DataInputStream(new ByteArrayInputStream(badBaos.toByteArray())));
        } catch (IOException expected) {
            rejected = true;
        }
        eq(rejected, true, "oversized frame rejected");

        // Strict ownership entry validation.
        String validHash = ContactsFormatting.sha256Hex("contact-1");
        eq(ContactsFormatting.isValidAndroidId("42"), true, "valid numeric id");
        eq(ContactsFormatting.isValidAndroidId(""), false, "empty id rejected");
        eq(ContactsFormatting.isValidAndroidId("-1"), false, "negative id rejected");
        eq(ContactsFormatting.isValidAndroidId("abc"), false, "non-numeric id rejected");
        eq(ContactsFormatting.isValidContactHash(validHash), true, "valid 64-hex hash");
        eq(ContactsFormatting.isValidContactHash(validHash.toUpperCase(java.util.Locale.ROOT)), false, "uppercase hex rejected");
        eq(ContactsFormatting.isValidContactHash(validHash.substring(0, 63)), false, "short hash rejected");
        eq(ContactsFormatting.isValidOwnershipHash(ContactsFormatting.PENDING_HASH), true, "pending marker valid");
        eq(ContactsFormatting.isValidOwnershipHash(""), false, "empty hash rejected");
        eq(ContactsFormatting.isValidOwnershipEntry("42", "CN-1", validHash), true, "valid entry");
        eq(ContactsFormatting.isValidOwnershipEntry("42", "CN-1", ContactsFormatting.PENDING_HASH), true, "valid pending entry");
        eq(ContactsFormatting.isValidOwnershipEntry("42", "", validHash), false, "empty cnId rejected");
        eq(ContactsFormatting.isValidOwnershipEntry("42", null, validHash), false, "null cnId rejected");
        eq(ContactsFormatting.isValidOwnershipEntry("abc", "CN-1", validHash), false, "bad aid rejected");
        eq(ContactsFormatting.isValidOwnershipEntry("42", "CN-1", "not-hex"), false, "bad hash rejected");

        // Durable write and invalidation ordering.
        testDurableOps();

        // Post-persistence consent recheck and interrupted update recovery.
        testPrepareCommitConsentAndPendingUpdate();

        // Lock-step batch protocol across 24, 25, 26, and 50 contacts.
        for (int count : new int[]{24, 25, 26, 50}) {
            testBatchProtocol(count);
        }

        // Cursor exhaustion checks, truncated stream handling, and surviving-root deletion guard.
        testCursorCompletenessAndTruncatedStream();
        testMoveStateToTrashGuard();

        System.out.println("ContactsSyncTest OK");
    }

    private static void testCursorCompletenessAndTruncatedStream() throws IOException {
        eq(ContactsFormatting.isCursorExhausted(50, 50, true), true, "full cursor exhausted");
        eq(ContactsFormatting.isCursorExhausted(50, 25, false), false, "truncated cursor rejected");
        eq(ContactsFormatting.isCursorExhausted(50, 50, false), false, "not afterLast rejected");
        eq(ContactsFormatting.isCursorExhausted(0, 0, true), true, "empty cursor exhausted");
        eq(ContactsFormatting.isCursorExhausted(0, 0, false), true, "empty cursor before-first allowed");
        eq(ContactsFormatting.isCursorExhausted(-1, 0, true), false, "unknown count rejected");

        // Host stops at 25 of 50 rows and sends error instead of end -> guest performs 0 deletions/finish.
        PipedOutputStream h2gRaw = new PipedOutputStream();
        PipedInputStream guestInRaw = new PipedInputStream(h2gRaw, 65536);
        AtomicBoolean finishSent = new AtomicBoolean(false);
        AtomicBoolean hostErr = new AtomicBoolean(false);

        Thread host = new Thread(() -> {
            try {
                DataOutputStream out = new DataOutputStream(h2gRaw);
                for (int i = 1; i <= 25; i++) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"contact\",\"id\":\"" + i + "\"}");
                }
                ContactsFormatting.writeFrame(out, "{\"type\":\"error\",\"reason\":\"data_query_failed\"}");
            } catch (Throwable t) {
                hostErr.set(true);
            }
        });
        host.start();

        DataInputStream gIn = new DataInputStream(guestInRaw);
        boolean streamComplete = false;
        boolean sawError = false;
        while (true) {
            String frame = ContactsFormatting.readFrame(gIn);
            if (frame == null) break;
            if (frame.contains("\"type\":\"error\"")) {
                sawError = true;
                break;
            }
            if (frame.contains("\"type\":\"end\"")) {
                streamComplete = true;
                break;
            }
        }
        if (streamComplete) {
            finishSent.set(true);
        }
        try { host.join(5000); } catch (InterruptedException e) { throw new AssertionError(e); }
        eq(hostErr.get(), false, "truncated host thread ok");
        eq(sawError, true, "guest received error for truncated cursor");
        eq(streamComplete, false, "truncated stream never marked complete");
        eq(finishSent.get(), false, "truncated stream never authorizes finish/deletions");
    }

    private static void testMoveStateToTrashGuard() throws IOException {
        File root = Files.createTempDirectory("contacts-trash-test").toFile();
        try {
            File home = new File(root, "home");
            File stateDir = new File(home, "contacts-sync");
            File trash = new File(root, "trash");
            if (!stateDir.mkdirs() || !trash.mkdirs()) throw new AssertionError("mkdirs failed");
            File mapFile = new File(stateDir, "map.json");
            byte[] content = "{\"42\":{\"cnId\":\"CN-1\",\"hash\":\"pending\"}}".getBytes(StandardCharsets.UTF_8);
            Files.write(mapFile.toPath(), content);

            // Failed root removal: ownership state MUST survive intact.
            boolean okSurvive = ContactsFormatting.moveStateToTrash(
                    false, home, trash, "iPhone14,7", "contacts-sync", "contacts.sock");
            eq(okSurvive, true, "surviving root returns true");
            eq(mapFile.isFile(), true, "ownership map preserved when root survives");
            eq(new String(Files.readAllBytes(mapFile.toPath()), StandardCharsets.UTF_8),
                    new String(content, StandardCharsets.UTF_8),
                    "ownership map content untouched");

            // Successful root removal: ownership state MUST move to trash.
            boolean okMoved = ContactsFormatting.moveStateToTrash(
                    true, home, trash, "iPhone14,7", "contacts-sync", "contacts.sock");
            eq(okMoved, true, "removed root moves state to trash");
            eq(stateDir.exists(), false, "state dir removed from home");
            String[] trashed = trash.list();
            eq(trashed != null && trashed.length == 1 && trashed[0].startsWith("iPhone14,7-contacts-sync-"),
                    true, "state dir moved into trash");
        } finally {
            deleteRec(root);
        }
    }

    private static void testPrepareCommitConsentAndPendingUpdate() throws IOException {
        File dir = Files.createTempDirectory("contacts-prep-test").toFile();
        try {
            File stateDir = new File(dir, "contacts-sync");
            File containerFile = new File(stateDir, "container.id");
            File mapFile = new File(stateDir, "map.json");
            File stampFile = new File(stateDir, "applied.stamp");
            String hashA = ContactsFormatting.sha256Hex("alice-A");

            // 1. Opt-out during checkpoint persistence must return false (no "ok" sent).
            AtomicBoolean active = new AtomicBoolean(true);
            ContactsFormatting.DurableOps optOutOps = new ContactsFormatting.DurableOps() {
                @Override
                public void chmod0700(File d) { }
                @Override
                public void chmod0600(File f) { }
                @Override
                public void rename(File from, File to) throws IOException {
                    if (!from.renameTo(to)) throw new IOException("rename failed");
                }
                @Override
                public void fsyncDir(File d) {
                    active.set(false);
                }
            };
            ContactsFormatting.PrepareState prep1 = new ContactsFormatting.PrepareState(false, false, false);
            byte[] mapBytes1 = ("{\"42\":{\"cnId\":\"CN-1\",\"hash\":\"" + hashA + "\"}}")
                    .getBytes(StandardCharsets.UTF_8);
            boolean authorized = ContactsFormatting.executePrepareCommit(
                    active::get, prep1, containerFile, "LOCAL-1", mapFile, stampFile, mapBytes1, optOutOps);
            eq(authorized, false, "opt-out during persistence blocks prepare_commit ack");

            // 2. Interrupted update records pending hash and invalidates applied.stamp.
            Files.write(stampFile.toPath(), "old-stamp\n".getBytes(StandardCharsets.UTF_8));
            ContactsFormatting.DurableOps noopOps = new ContactsFormatting.DurableOps() {
                @Override
                public void chmod0700(File d) { }
                @Override
                public void chmod0600(File f) { }
                @Override
                public void rename(File from, File to) throws IOException {
                    if (!from.renameTo(to)) throw new IOException("rename failed");
                }
                @Override
                public void fsyncDir(File d) { }
            };
            ContactsFormatting.PrepareState prep2 = new ContactsFormatting.PrepareState(true, true, false);
            byte[] pendingUpdate = "{\"42\":{\"cnId\":\"CN-1\",\"hash\":\"pending\"}}"
                    .getBytes(StandardCharsets.UTF_8);
            boolean ok = ContactsFormatting.executePrepareCommit(
                    () -> true, prep2, containerFile, "LOCAL-1", mapFile, stampFile, pendingUpdate, noopOps);
            eq(ok, true, "update prepare_commit authorized");
            eq(stampFile.exists(), false, "applied.stamp invalidated before update save");
            String persisted = new String(Files.readAllBytes(mapFile.toPath()), StandardCharsets.UTF_8);
            eq(persisted.contains("\"pending\""), true, "updated card marked pending before save");
            // When Android reverts to hashA after losing commit reply, pending != hashA forces re-sync.
            eq(ContactsFormatting.PENDING_HASH.equals(hashA), false, "pending update never matches reverted hash");

            // 3. Container replacement writes map.json BEFORE container.id, so an interrupted map
            //    write preserves OLD-CONTAINER and never pairs NEW-CONTAINER with stale ownership.
            List<String> renameOrder = new ArrayList<>();
            ContactsFormatting.DurableOps orderOps = new ContactsFormatting.DurableOps() {
                @Override
                public void chmod0700(File d) { }
                @Override
                public void chmod0600(File f) { }
                @Override
                public void rename(File from, File to) throws IOException {
                    renameOrder.add(to.getName());
                    if (!from.renameTo(to)) throw new IOException("rename failed");
                }
                @Override
                public void fsyncDir(File d) { }
            };
            Files.write(containerFile.toPath(), "OLD-CONTAINER\n".getBytes(StandardCharsets.UTF_8));
            ContactsFormatting.PrepareState prepOrder = new ContactsFormatting.PrepareState(false, false, true);
            boolean orderOk = ContactsFormatting.executePrepareCommit(
                    () -> true, prepOrder, containerFile, "NEW-CONTAINER", mapFile, stampFile,
                    "{}".getBytes(StandardCharsets.UTF_8), orderOps);
            eq(orderOk, true, "container replacement prepare_commit authorized");
            eq(renameOrder, Arrays.asList("map.json", "container.id"),
                    "map.json persisted before container.id");

            Files.write(containerFile.toPath(), "OLD-CONTAINER\n".getBytes(StandardCharsets.UTF_8));
            ContactsFormatting.DurableOps failMapOps = new ContactsFormatting.DurableOps() {
                @Override
                public void chmod0700(File d) { }
                @Override
                public void chmod0600(File f) { }
                @Override
                public void rename(File from, File to) throws IOException {
                    if (to.getName().equals("map.json")) throw new IOException("disk full");
                    if (!from.renameTo(to)) throw new IOException("rename failed");
                }
                @Override
                public void fsyncDir(File d) { }
            };
            ContactsFormatting.PrepareState prepFail = new ContactsFormatting.PrepareState(false, false, true);
            boolean mapFailed = false;
            try {
                ContactsFormatting.executePrepareCommit(
                        () -> true, prepFail, containerFile, "NEW-CONTAINER", mapFile, stampFile,
                        "{}".getBytes(StandardCharsets.UTF_8), failMapOps);
            } catch (IOException expected) {
                mapFailed = true;
            }
            eq(mapFailed, true, "failed map write throws during container replacement");
            eq(prepFail.containerPersisted, false, "containerPersisted remains false on map failure");
            eq(new String(Files.readAllBytes(containerFile.toPath()), StandardCharsets.UTF_8).trim(),
                    "OLD-CONTAINER",
                    "OLD-CONTAINER preserved when map.json replacement fails");
        } finally {
            deleteRec(dir);
        }
    }

    private static void testBatchProtocol(int totalContacts) throws IOException {
        PipedOutputStream h2gRaw = new PipedOutputStream();
        PipedInputStream guestInRaw = new PipedInputStream(h2gRaw, 65536);
        PipedOutputStream g2hRaw = new PipedOutputStream();
        PipedInputStream hostInRaw = new PipedInputStream(g2hRaw, 65536);

        AtomicInteger hostBatchEnds = new AtomicInteger(0);
        AtomicReference<Throwable> hostError = new AtomicReference<>();
        Map<String, String> committed = Collections.synchronizedMap(new LinkedHashMap<>());

        Thread host = new Thread(() -> {
            try {
                DataInputStream in = new DataInputStream(hostInRaw);
                DataOutputStream out = new DataOutputStream(h2gRaw);
                int batchCount = 0;
                for (int i = 1; i <= totalContacts; i++) {
                    ContactsFormatting.writeFrame(out, "{\"type\":\"contact\",\"id\":\"" + i + "\"}");
                    batchCount++;
                    if (ContactsFormatting.shouldEmitBatchEnd(batchCount, i < totalContacts)) {
                        hostBatchEnds.incrementAndGet();
                        ContactsFormatting.writeFrame(out, "{\"type\":\"batch_end\"}");
                        String prep = ContactsFormatting.readFrame(in);
                        eq(prep, "{\"op\":\"prepare_commit\"}", "host expects prepare_commit");
                        ContactsFormatting.writeFrame(out, "{\"type\":\"ok\"}");
                        String commit = ContactsFormatting.readFrame(in);
                        eq(commit, "{\"op\":\"commit\"}", "host expects commit");
                        ContactsFormatting.writeFrame(out, "{\"type\":\"ok\"}");
                        String next = ContactsFormatting.readFrame(in);
                        eq(next, "{\"op\":\"next\"}", "host expects next");
                        batchCount = 0;
                    }
                }
                ContactsFormatting.writeFrame(out, "{\"type\":\"end\",\"count\":" + totalContacts + "}");
                if (batchCount > 0) {
                    String prep = ContactsFormatting.readFrame(in);
                    eq(prep, "{\"op\":\"prepare_commit\"}", "host expects final prepare_commit");
                    ContactsFormatting.writeFrame(out, "{\"type\":\"ok\"}");
                    String commit = ContactsFormatting.readFrame(in);
                    eq(commit, "{\"op\":\"commit\"}", "host expects final commit");
                    ContactsFormatting.writeFrame(out, "{\"type\":\"ok\"}");
                }
                String fin = ContactsFormatting.readFrame(in);
                eq(fin, "{\"op\":\"finish\"}", "host expects finish");
                ContactsFormatting.writeFrame(out, "{\"type\":\"ok\"}");
            } catch (Throwable t) {
                hostError.set(t);
            }
        });
        host.start();

        DataInputStream gIn = new DataInputStream(guestInRaw);
        DataOutputStream gOut = new DataOutputStream(g2hRaw);
        List<String> pending = new ArrayList<>();
        int received = 0;
        while (true) {
            String frame = ContactsFormatting.readFrame(gIn);
            if (frame == null) throw new AssertionError("unexpected EOF for count=" + totalContacts);
            if (frame.contains("\"type\":\"batch_end\"")) {
                if (!pending.isEmpty()) {
                    ContactsFormatting.writeFrame(gOut, "{\"op\":\"prepare_commit\"}");
                    eq(ContactsFormatting.readFrame(gIn), "{\"type\":\"ok\"}", "guest batch prepare ok");
                    for (String id : pending) committed.put(id, "ok");
                    ContactsFormatting.writeFrame(gOut, "{\"op\":\"commit\"}");
                    eq(ContactsFormatting.readFrame(gIn), "{\"type\":\"ok\"}", "guest batch commit ok");
                    pending.clear();
                }
                ContactsFormatting.writeFrame(gOut, "{\"op\":\"next\"}");
            } else if (frame.contains("\"type\":\"end\"")) {
                break;
            } else if (frame.contains("\"type\":\"contact\"")) {
                received++;
                pending.add(Integer.toString(received));
            } else {
                throw new AssertionError("unexpected frame: " + frame);
            }
        }
        if (!pending.isEmpty()) {
            ContactsFormatting.writeFrame(gOut, "{\"op\":\"prepare_commit\"}");
            eq(ContactsFormatting.readFrame(gIn), "{\"type\":\"ok\"}", "guest final prepare ok");
            for (String id : pending) committed.put(id, "ok");
            ContactsFormatting.writeFrame(gOut, "{\"op\":\"commit\"}");
            eq(ContactsFormatting.readFrame(gIn), "{\"type\":\"ok\"}", "guest final commit ok");
            pending.clear();
        }
        ContactsFormatting.writeFrame(gOut, "{\"op\":\"finish\"}");
        eq(ContactsFormatting.readFrame(gIn), "{\"type\":\"ok\"}", "guest finish ok");

        try {
            host.join(5000);
        } catch (InterruptedException e) {
            throw new AssertionError("host thread interrupted", e);
        }
        if (host.isAlive()) throw new AssertionError("host thread timed out for count=" + totalContacts);
        if (hostError.get() != null) throw new AssertionError("host failed for count=" + totalContacts, hostError.get());
        eq(received, totalContacts, "received count=" + totalContacts);
        eq(committed.size(), totalContacts, "committed count=" + totalContacts);
        eq(hostBatchEnds.get(), (totalContacts - 1) / ContactsFormatting.STREAM_BATCH_SIZE,
                "batch_end count for " + totalContacts);
    }

    private static void testDurableOps() throws IOException {
        File dir = Files.createTempDirectory("contacts-durable-test").toFile();
        try {
            File stateDir = new File(dir, "contacts-sync");
            File target = new File(stateDir, "map.json");
            List<String> events = new ArrayList<>();
            ContactsFormatting.DurableOps ops = new ContactsFormatting.DurableOps() {
                @Override
                public void chmod0700(File d) { events.add("chmod0700"); }
                @Override
                public void chmod0600(File f) { events.add("chmod0600"); }
                @Override
                public void rename(File from, File to) throws IOException {
                    events.add("rename");
                    if (!from.renameTo(to)) throw new IOException("rename failed");
                }
                @Override
                public void fsyncDir(File d) { events.add("fsyncDir"); }
            };
            byte[] payload = "{\"42\":{\"cnId\":\"CN-1\",\"hash\":\"pending\"}}".getBytes(StandardCharsets.UTF_8);
            ContactsFormatting.writeAtomicDurable(target, payload, ops);
            eq(events, Arrays.asList("chmod0700", "chmod0600", "rename", "fsyncDir"),
                    "durable write call order");
            eq(new String(Files.readAllBytes(target.toPath()), StandardCharsets.UTF_8),
                    new String(payload, StandardCharsets.UTF_8),
                    "durable write content");
            eq(new File(stateDir, "map.json.tmp").exists(), false, "no leftover tmp file");

            // Failed chmod0600 cleans up tmp and preserves prior target content.
            ContactsFormatting.DurableOps failingOps = new ContactsFormatting.DurableOps() {
                @Override
                public void chmod0700(File d) { }
                @Override
                public void chmod0600(File f) throws IOException { throw new IOException("chmod boom"); }
                @Override
                public void rename(File from, File to) throws IOException { throw new AssertionError("must not rename"); }
                @Override
                public void fsyncDir(File d) { }
            };
            boolean failed = false;
            try {
                ContactsFormatting.writeAtomicDurable(target, "corrupt".getBytes(StandardCharsets.UTF_8), failingOps);
            } catch (IOException expected) {
                failed = true;
            }
            eq(failed, true, "failing chmod throws");
            eq(new File(stateDir, "map.json.tmp").exists(), false, "tmp deleted on failure");
            eq(new String(Files.readAllBytes(target.toPath()), StandardCharsets.UTF_8),
                    new String(payload, StandardCharsets.UTF_8),
                    "prior target preserved on failure");

            // Invalidate removes file and fsyncs parent dir; second call is idempotent.
            events.clear();
            ContactsFormatting.invalidateFileDurable(target, ops);
            eq(target.exists(), false, "invalidated file deleted");
            eq(events, Collections.singletonList("fsyncDir"), "invalidate fsyncs parent dir");
            events.clear();
            ContactsFormatting.invalidateFileDurable(target, ops);
            eq(events, Collections.singletonList("fsyncDir"), "idempotent invalidate fsyncs parent dir");
        } finally {
            deleteRec(dir);
        }
    }

    private static void deleteRec(File f) {
        if (f == null || !f.exists()) return;
        File[] children = f.listFiles();
        if (children != null) {
            for (File child : children) deleteRec(child);
        }
        f.delete();
    }
}

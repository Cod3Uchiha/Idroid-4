// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.util.concurrent.CountDownLatch;

/** Standalone unit test for {@link FileWrites}. Run directly with {@code javac} and {@code java}. */
public final class FileWritesTest {
    private static void check(boolean ok, String msg) {
        if (!ok) throw new AssertionError(msg);
    }

    public static void main(String[] args) throws InterruptedException {
        // A descriptor that never opened (openDocument threw) is not a save: nothing was written,
        // so the file is still "made, not yet saved into" and a later writer ends it.
        FileWrites failed = new FileWrites();
        failed.made("8:42");
        failed.opened("8:42");
        failed.failed("8:42");
        check(!failed.writing("8:42"), "a failed open leaves no descriptor");
        check(failed.placeholder("8:42"), "a failed open is not a save: the mark stays");
        // The application retries, and this time the save completes: the mark ends then.
        failed.opened("8:42");
        check(failed.writing("8:42") && failed.placeholder("8:42"), "the retry is being written");
        failed.closed("8:42");
        check(!failed.writing("8:42"), "the retry closed");
        check(!failed.placeholder("8:42"), "a completed save ends the mark");

        // A failed open that never opened a descriptor at all changes nothing about the mark.
        FileWrites neverOpened = new FileWrites();
        neverOpened.made("8:49");
        neverOpened.failed("8:49");
        check(neverOpened.placeholder("8:49"), "no descriptor, no save, the mark stays");

        // A writer that opens and closes: both marks end with the last descriptor.
        FileWrites saved = new FileWrites();
        saved.made("8:41");
        saved.opened("8:41");
        check(saved.writing("8:41"), "a descriptor is open");
        check(saved.placeholder("8:41"), "still only made while it is being written");
        saved.closed("8:41");
        check(!saved.writing("8:41"), "no descriptor is open");
        check(!saved.placeholder("8:41"), "saved into: no longer only made");

        // A document made and never opened is still waiting for its save.
        FileWrites waiting = new FileWrites();
        waiting.made("8:43");
        check(!waiting.writing("8:43"), "nothing is writing it");
        check(waiting.placeholder("8:43"), "made, not yet saved into");

        // Two descriptors: the first close keeps the file unfinished, the second ends it.
        FileWrites two = new FileWrites();
        two.made("8:44");
        two.opened("8:44");
        two.opened("8:44");
        two.closed("8:44");
        check(two.writing("8:44"), "one descriptor is still open");
        check(two.placeholder("8:44"), "still being written");
        two.closed("8:44");
        check(!two.writing("8:44"), "no descriptor is open");
        check(!two.placeholder("8:44"), "saved into: no longer only made");

        // A close for a file nothing opened changes nothing, and no identity is no state.
        FileWrites unknown = new FileWrites();
        unknown.made("8:45");
        unknown.closed("8:45");
        check(unknown.placeholder("8:45"), "a made file nobody opened is still waiting");
        unknown.closed(null);
        unknown.opened(null);
        unknown.made(null);
        check(!unknown.writing(null) && !unknown.placeholder(null), "no identity, no state");

        // A deleted file's mark goes with it, and only when the delete succeeded. The identity is
        // read again after the unlink: a path that no longer resolves is the file that went.
        FileWrites deleted = new FileWrites();
        deleted.made("8:46");
        String[] at = {"8:46"};
        check(deleted.deleted(() -> at[0], () -> {
            at[0] = null;
            return true;
        }), "the file is reported gone");
        check(!deleted.placeholder("8:46"), "a deleted file leaves no mark");

        FileWrites kept = new FileWrites();
        kept.made("8:47");
        check(!kept.deleted(() -> "8:47", () -> false), "a failed delete is reported");
        check(kept.placeholder("8:47"), "a failed delete keeps the mark");

        // The path now names another entry: the one we identified is the one that went, so its
        // mark goes and the new entry's own mark is untouched.
        FileWrites replaced = new FileWrites();
        replaced.made("8:50");
        String[] now = {"8:50"};
        check(replaced.deleted(() -> now[0], () -> {
            now[0] = "8:51";
            return true;
        }), "the delete is reported");
        check(!replaced.placeholder("8:50"), "the identified entry went, so its mark goes");

        // The same entry still stands after the delete: the unlink took something else, and the
        // mark of a document that is still there is not ours to drop.
        FileWrites stillThere = new FileWrites();
        stillThere.made("8:52");
        check(stillThere.deleted(() -> "8:52", () -> true), "the delete is reported");
        check(stillThere.placeholder("8:52"), "an entry that still stands keeps its mark");

        // Only a regular file's own identity is forgotten: a link's target keeps its mark, and a
        // folder never has one.
        check(FileWrites.ownFile(0100644), "a regular file");
        check(!FileWrites.ownFile(0120777), "a symbolic link");
        check(!FileWrites.ownFile(0040755), "a folder");
        check(!FileWrites.ownFile(0010644), "a named pipe");

        // The unlink and the removal are one critical section: a new document that takes the
        // freed inode cannot register its own mark in between, and keeps it afterwards.
        final FileWrites race = new FileWrites();
        race.made("8:48");
        final CountDownLatch inside = new CountDownLatch(1);
        final CountDownLatch release = new CountDownLatch(1);
        Thread deleter = new Thread(() -> race.deleted(() -> "8:48", () -> {
            inside.countDown();
            try {
                release.await();
            } catch (InterruptedException ignored) {
            }
            return true;
        }), "deleter");
        deleter.setDaemon(true);
        deleter.start();
        inside.await();
        Thread maker = new Thread(() -> race.made("8:48"), "maker");
        maker.setDaemon(true);
        maker.start();
        try {
            maker.join(300);
            check(maker.isAlive(), "a registration waits for the delete's critical section");
        } finally {
            release.countDown();  // a failed check must not leave the deleter waiting
        }
        deleter.join(2000);
        maker.join(2000);
        check(race.placeholder("8:48"), "the new document keeps the mark it registered");

        System.out.println("FileWritesTest passed: a failed open keeps the mark, a save ends it, the last close and a delete end it");
    }
}

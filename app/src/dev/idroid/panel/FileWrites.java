// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.util.HashMap;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;

/**
 * The files an Android app has open for writing through the Files provider, by identity (device
 * and inode, which a rename keeps): how many descriptors, and which of them createDocument made
 * that no writer has closed yet (empty, but not a finished save).
 *
 * <p>A descriptor that never opened counts as one that closed: it cannot write, so the file is
 * not being written and is no longer waiting for a save. Both paths go through {@link #closed},
 * so a failed open cannot leave a file marked as unfinished for good.
 *
 * <p>Kept free of Android imports so a host JVM test runs it (tests/host/FileWritesTest.java).
 */
final class FileWrites {
    private final Map<String, Integer> writers = new HashMap<>();
    private final Set<String> placeholders = new HashSet<>();

    /** A descriptor opened for writing on that file. */
    synchronized void opened(String key) {
        if (key == null) return;
        Integer count = writers.get(key);
        writers.put(key, count == null ? 1 : count + 1);
    }

    /** A descriptor closed, or one that never opened: the last of them ends "only made, not saved into". */
    synchronized void closed(String key) {
        if (key == null) return;
        Integer count = writers.get(key);
        if (count == null) return;
        if (count > 1) writers.put(key, count - 1);
        else {
            writers.remove(key);
            placeholders.remove(key);
        }
    }

    /** A file createDocument made: empty until a writer closes it. */
    synchronized void made(String key) {
        if (key != null) placeholders.add(key);
    }

    synchronized boolean writing(String key) {
        return key != null && writers.containsKey(key);
    }

    synchronized boolean placeholder(String key) {
        return key != null && placeholders.contains(key);
    }

    /** The file-type mask of st_mode, and the type of a regular file. */
    private static final int S_IFMT = 0170000, S_IFREG = 0100000;

    /**
     * Whether a directory entry is a regular file, whose own identity is the one to forget: a
     * link's target keeps its mark when the link goes, and a folder never has one.
     */
    static boolean ownFile(int mode) {
        return (mode & S_IFMT) == S_IFREG;
    }

    /**
     * Deletes a file and forgets its mark in one critical section. The unlink frees the inode,
     * and one that a concurrent createDocument takes for a new document must keep the mark it
     * registers, so the two cannot be apart. Returns whether the file is gone.
     */
    synchronized boolean deleted(String key, BooleanSupplier unlink) {
        boolean gone = unlink.getAsBoolean();
        if (gone && key != null) placeholders.remove(key);
        return gone;
    }
}

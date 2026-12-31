// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;

/** LogTail.read over a log that is truncated while it is read (Kernel.why, ikernel.log). */
public final class LogTailTest {
    private static File temp(byte[] content) throws IOException {
        File f = File.createTempFile("logtail", ".log");
        Files.write(f.toPath(), content);
        return f;
    }

    public static void main(String[] args) throws Exception {
        // 1. A log longer than the tail: exactly the last bytes, ending at EOF.
        byte[] big = new byte[10_000];
        for (int i = 0; i < big.length; i++) big[i] = (byte) ('a' + i % 26);
        File bigFile = temp(big);
        byte[] tail = LogTail.read(bigFile, 4096);
        if (tail.length != 4096) throw new AssertionError("tail length " + tail.length);
        if (!Arrays.equals(tail, Arrays.copyOfRange(big, big.length - 4096, big.length)))
            throw new AssertionError("tail is not the end of the log");
        Files.delete(bigFile.toPath());

        // 2. A log shorter than the tail: all of it. 3. An empty one: nothing, and no exception.
        File small = temp("short\n".getBytes(StandardCharsets.UTF_8));
        if (!Arrays.equals(LogTail.read(small, 4096), "short\n".getBytes(StandardCharsets.UTF_8)))
            throw new AssertionError("a short log is not read whole");
        Files.delete(small.toPath());
        File empty = temp(new byte[0]);
        if (LogTail.read(empty, 4096).length != 0) throw new AssertionError("an empty log gave bytes");
        Files.delete(empty.toPath());

        // 4. The log shrinks while it is read, as a new boot's redirectOutput truncates it. Every
        //    read returns bytes or throws IOException; a buffer sized from a second length() call
        //    throws NegativeArraySizeException instead, which the caller does not catch.
        File churn = temp(new byte[8192]);
        final boolean[] stop = {false};
        Thread writer = new Thread(() -> {
            try (RandomAccessFile f = new RandomAccessFile(churn, "rw")) {
                while (!stop[0]) {
                    f.setLength(8192);
                    f.setLength(0);
                }
            } catch (IOException e) {
                throw new AssertionError("the truncating writer failed: " + e, e);
            }
        });
        writer.setDaemon(true);
        writer.start();
        int reads = 0, eofs = 0;
        try {
            for (int i = 0; i < 20_000; i++) {
                try {
                    if (LogTail.read(churn, 4096).length > 4096)
                        throw new AssertionError("more than the tail came back");
                    reads++;
                } catch (IOException e) {
                    eofs++;  // truncated between the size and the read: the caller logs and returns null
                } catch (RuntimeException e) {
                    throw new AssertionError("a truncating log threw " + e, e);
                }
            }
        } finally {
            stop[0] = true;
            writer.join(5000);
            Files.delete(churn.toPath());
        }
        if (reads + eofs != 20_000) throw new AssertionError("lost a read");
        if (eofs == 0) System.out.println("note: no truncation landed inside a read this run");

        System.out.println("LogTailTest passed (" + reads + " reads, " + eofs + " hit a truncation)");
    }
}

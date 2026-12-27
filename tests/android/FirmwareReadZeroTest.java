// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.RandomAccessFile;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.CRC32;

/** Verifies FirmwareDownload stream loops ignore 0-byte reads on host JVM and Android ART. */
public final class FirmwareReadZeroTest {
    private static final class ScriptedInputStream extends InputStream {
        private final Object[] steps;
        private int index;

        ScriptedInputStream(Object... steps) {
            this.steps = steps;
        }

        @Override public int read() {
            throw new UnsupportedOperationException();
        }

        @Override public int read(byte[] b, int off, int len) {
            if (index >= steps.length) return -1;
            Object step = steps[index++];
            if (step instanceof Integer) return (Integer) step;
            byte[] chunk = (byte[]) step;
            if (chunk.length > len) throw new IllegalStateException("chunk too large");
            System.arraycopy(chunk, 0, b, off, chunk.length);
            return chunk.length;
        }
    }

    private static void check(boolean ok, String label) {
        if (!ok) throw new AssertionError(label);
        System.out.println("PASS " + label);
    }

    private static long crcOf(byte[] data) {
        CRC32 crc = new CRC32();
        crc.update(data);
        return crc.getValue();
    }

    public static void main(String[] args) throws Exception {
        byte[] part1 = "firmware-".getBytes(StandardCharsets.UTF_8);
        byte[] part2 = "payload-ok".getBytes(StandardCharsets.UTF_8);
        byte[] expected = "firmware-payload-ok".getBytes(StandardCharsets.UTF_8);
        long expectedCrc = crcOf(expected);

        FirmwareDownload dl = FirmwareDownload.forMember(null, 1000, 1000, 0);

        // 1. readAll ignores leading and mid-stream zero-byte reads.
        byte[] gotReadAll = FirmwareDownload.readAll(new ScriptedInputStream(0, part1, 0, part2, 0));
        check(Arrays.equals(gotReadAll, expected), "readAll ignores 0-byte reads");

        // 2. crc ignores zero-byte reads instead of truncating checksum calculation.
        long gotCrc = dl.crc(new ScriptedInputStream(0, part1, 0, part2, 0));
        check(gotCrc == expectedCrc,
                "crc matches full payload across 0-byte reads (" + gotCrc + " == " + expectedCrc + ")");

        // 3. inflateStream ignores zero-byte reads instead of failing with short deflated member.
        ByteArrayOutputStream inflated = new ByteArrayOutputStream();
        long gotInflateCrc = dl.inflateStream(
                new ScriptedInputStream(0, part1, 0, part2, 0), inflated, expected.length);
        check(gotInflateCrc == expectedCrc && Arrays.equals(inflated.toByteArray(), expected),
                "inflateStream writes full payload and CRC across 0-byte reads");

        // 4. copyChunk ignores zero-byte reads and writes the full byte range.
        File tmpDir = new File("/data/local/tmp");
        File tmp = tmpDir.isDirectory() && tmpDir.canWrite()
                ? File.createTempFile("fw-chunk-zero-", ".part", tmpDir)
                : File.createTempFile("fw-chunk-zero-", ".part");
        try (RandomAccessFile raf = new RandomAccessFile(tmp, "rw");
             FileChannel ch = raf.getChannel()) {
            long[] cursor = {0};
            ByteBuffer buf = ByteBuffer.allocate(64);
            dl.copyChunk(new ScriptedInputStream(0, part1, 0, part2, 0),
                    ch, buf, cursor, expected.length, new AtomicReference<>());
            check(cursor[0] == expected.length,
                    "copyChunk advances cursor to full length across 0-byte reads (" + cursor[0] + ")");
            byte[] written = new byte[expected.length];
            raf.seek(0);
            raf.readFully(written);
            check(Arrays.equals(written, expected), "copyChunk writes full bytes across 0-byte reads");
        } finally {
            tmp.delete();
        }

        // 5. stop() still interrupts a stream that returns zero bytes.
        FirmwareDownload stoppedDl = FirmwareDownload.forMember(null, 1000, 1000, 0);
        stoppedDl.stop();
        boolean stoppedThrew = false;
        try {
            stoppedDl.crc(new ScriptedInputStream(0));
        } catch (IOException e) {
            stoppedThrew = e.getClass().getSimpleName().equals("Stopped");
        }
        check(stoppedThrew, "crc aborts immediately on stop() during 0-byte read");
        System.out.println("FirmwareReadZeroTest: PASS");
    }
}

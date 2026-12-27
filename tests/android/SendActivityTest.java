// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.util.Arrays;

/** A file sent to iOS has its own name only when all of it is there. */
public final class SendActivityTest {
    private static void check(boolean ok, String what) {
        if (!ok) throw new AssertionError(what);
    }

    private static String names(File dir) {
        String[] all = dir.list();
        Arrays.sort(all);
        return String.join("|", all);
    }

    /** `size` bytes, and then `end`. */
    private static InputStream stream(int size, Runnable end) {
        return new InputStream() {
            private int left = size;

            @Override public int read() { throw new UnsupportedOperationException(); }

            @Override public int read(byte[] b, int off, int len) throws IOException {
                if (left == 0) {
                    end.run();
                    throw new IOException("the sender went");
                }
                int n = Math.min(left, len);
                left -= n;
                return n;
            }
        };
    }

    public static void main(String[] args) throws Exception {
        if (args.length == 1) {  // the child: this process ends in the middle of a copy
            SendActivity.receive(stream(200000, () -> Runtime.getRuntime().halt(9)), new File(args[0]), "video.mp4");
            return;
        }
        File dir = Files.createTempDirectory("send").toFile();
        Process child = new ProcessBuilder(System.getProperty("java.home") + "/bin/java", "-cp",
                System.getProperty("java.class.path"), SendActivityTest.class.getName(), dir.getPath()).inheritIO().start();
        check(child.waitFor() == 9, "the child ended in the copy");
        check(dir.list().length == 1 && dir.list()[0].startsWith("."), "a short file shows: " + names(dir));

        // The next send clears that away, and leaves alone what this process is writing and any
        // other name, hidden or not.
        File own = new File(dir, ".send-notes");
        check(own.createNewFile(), "a file of the user's");
        InputStream second = stream(100000, () -> {
            SendActivity.discardParts(dir);
            check(dir.list().length == 2 && own.exists(), "the leftover goes, the rest stays: " + names(dir));
        });
        try {
            SendActivity.receive(second, dir, "video.mp4");
            throw new AssertionError("a broken stream is no file");
        } catch (IOException expected) { }
        check(names(dir).equals(".send-notes") && own.delete(), "a failed copy left " + names(dir));

        byte[] data = new byte[150001];
        new java.util.Random(1).nextBytes(data);
        for (String name : new String[] {"a.b.txt", "a.b.txt", "plain", "plain"})
            check(Arrays.equals(data, Files.readAllBytes(
                    SendActivity.receive(new ByteArrayInputStream(data), dir, name).toPath())), name);
        check(names(dir).equals("a.b (2).txt|a.b.txt|plain|plain (2)"), names(dir));
        for (File f : dir.listFiles()) f.delete();

        // Two sends of one name at once: both files, each whole.
        Thread[] sends = new Thread[2];
        for (int i = 0; i < 2; i++) {
            byte[] mine = new byte[3000000];
            Arrays.fill(mine, (byte) (i + 1));
            sends[i] = new Thread(() -> {
                try { SendActivity.receive(new ByteArrayInputStream(mine), dir, "same.bin"); }
                catch (IOException e) { throw new AssertionError(e); }
            });
        }
        for (Thread t : sends) t.start();
        for (Thread t : sends) t.join();
        check(names(dir).equals("same (2).bin|same.bin"), names(dir));
        int sum = 0;
        for (File f : dir.listFiles()) {
            byte[] got = Files.readAllBytes(f.toPath());
            check(got.length == 3000000, f + " is short");
            for (byte b : got) check(b == got[0], f + " is mixed");
            sum += got[0];
            f.delete();
        }
        check(sum == 3, "one send twice");
        dir.delete();
        System.out.println("SendActivityTest passed");
    }
}

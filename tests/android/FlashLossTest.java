package dev.idroid.panel;

/**
 * Host-JVM checks for the preview-only flash still path. Compiles against CameraFlash alone:
 * no Android types, which is that class's own stated design goal. Needs a JRE and javac
 * (or ecj), no device.
 *
 * Run:  javac -d classes dev/idroid/panel/CameraFlash.java dev/idroid/panel/FlashLossTest.java
 *       java -cp classes dev.idroid.panel.FlashLossTest
 */
public final class FlashLossTest {
    static int fails = 0;

    static void check(String what, boolean ok) {
        System.out.println((ok ? "PASS  " : "FAIL  ") + what);
        if (!ok) fails++;
    }

    public static void main(String[] a) {
        // 1. A flashed frame that arrives while an earlier still waits for the sender used to be
        //    dropped and forgotten. It is now dropped and handed back.
        CameraFlash.PreviewShotTracker t = new CameraFlash.PreviewShotTracker();
        t.requestPlainShot();                                     // first shutter, preview only
        check("first plain still is stored",
                t.onFrameAcquired(10L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_STILL);
        t.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);        // second shutter, with flash
        t.setFlashTimestamp(20L);
        int second = t.onFrameAcquired(20L, true);                // its frame arrives now
        check("flashed frame reports a flash drop",
                second == CameraFlash.PreviewShotTracker.ACTION_DROP_FLASH);
        check("the flash mode comes back for re-queueing",
                t.takeDroppedFlashMode() == CameraFlash.CMD_STILL_FLASH_ON);
        check("the mode is handed out once", t.takeDroppedFlashMode() == 0);
        check("the flash is no longer awaited after the drop", !t.awaitingFlash());

        // 2. The re-queued shutter, fired again after the sender is free, is delivered.
        t.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        t.setFlashTimestamp(30L);
        check("the re-queued flashed shot is delivered",
                t.onFrameAcquired(30L, false) == CameraFlash.PreviewShotTracker.ACTION_SEND_STILL);

        // 3. A reader that closes while a plain still is reserved AND a flash is in flight used
        //    to restore only the plain one. Both come back now.
        CameraFlash.PreviewShotTracker u = new CameraFlash.PreviewShotTracker();
        u.requestPlainShot();
        u.onFrameAcquired(10L, true);                             // stored plain still
        u.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        u.setFlashTimestamp(20L);                                 // flashed frame not read yet
        check("reader close returns the flashed shutter to re-queue",
                u.onReaderClosed(true) == CameraFlash.CMD_STILL_FLASH_ON);
        check("the plain reservation is still queued", u.isBusyForNextFlash());
        check("nothing is left awaited", !u.awaitingFlash());

        // 4. Control: with nothing reserved and the sender free, a flashed frame is delivered.
        CameraFlash.PreviewShotTracker v = new CameraFlash.PreviewShotTracker();
        v.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        v.setFlashTimestamp(20L);
        check("control: flashed frame is delivered as a still",
                v.onFrameAcquired(20L, false) == CameraFlash.PreviewShotTracker.ACTION_SEND_STILL);
        check("control: no flash drop is pending", v.takeDroppedFlashMode() == 0);

        // 5. Control: with the sender busy and nothing reserved, it is stored, not dropped.
        CameraFlash.PreviewShotTracker w = new CameraFlash.PreviewShotTracker();
        w.expectFlashShot(CameraFlash.CMD_STILL_FLASH_ON);
        w.setFlashTimestamp(20L);
        check("control: flashed frame is stored while the sender is busy",
                w.onFrameAcquired(20L, true) == CameraFlash.PreviewShotTracker.ACTION_STORE_STILL);
        check("control: it is still reserved", w.isBusyForNextFlash());

        System.out.println(fails == 0 ? "all checks passed" : fails + " check(s) failed");
        if (fails != 0) System.exit(1);
    }
}

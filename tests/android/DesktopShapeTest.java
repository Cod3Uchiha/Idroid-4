// SPDX-License-Identifier: GPL-3.0-or-later
package dev.idroid.panel;

/** DesktopShape.shaped: a desktop window opened again in the device's shape. */
public final class DesktopShapeTest {
    private static final float IPHONE = 1170f / 2532f, WIDE = 16f / 9f;
    private static final int[] MONITOR = {0, 0, 2560, 1440};

    public static void main(String[] args) {
        // DeX's landscape window round an iPhone: as tall, iPhone-wide, about the same middle.
        int[] r = DesktopShape.shaped(new int[] {388, 199, 1772, 1134}, 40, IPHONE, MONITOR);
        if (r == null) throw new AssertionError("landscape window not shaped");
        float aspect = (float) (r[2] - r[0]) / (r[3] - r[1] - 40);
        if (Math.abs(aspect - IPHONE) > 0.01f) throw new AssertionError("aspect " + aspect);
        if (r[3] - r[1] != 935) throw new AssertionError("height " + (r[3] - r[1]));
        if (Math.abs((r[0] + r[2]) / 2 - 1080) > 1) throw new AssertionError("middle " + (r[0] + r[2]) / 2);
        // Near the shape already: left as it is.
        if (DesktopShape.shaped(new int[] {0, 0, 420, 940}, 40, IPHONE, MONITOR) != null)
            throw new AssertionError("near shape reshaped");
        // A tall window taller than the monitor allows: at most 85% of its height.
        r = DesktopShape.shaped(new int[] {0, 0, 2560, 1440}, 40, IPHONE, MONITOR);
        if (r[3] - r[1] != 1224) throw new AssertionError("max height " + (r[3] - r[1]));
        // Kept on the monitor: a window at its right edge moves in.
        r = DesktopShape.shaped(new int[] {2000, 100, 2560, 300}, 0, WIDE, MONITOR);
        if (r[2] > 2560 || r[0] < 0) throw new AssertionError("off monitor " + r[0] + ".." + r[2]);
        // A wide device on a narrow monitor: at most 85% of its width.
        r = DesktopShape.shaped(new int[] {0, 0, 300, 1000}, 0, WIDE, new int[] {0, 0, 1000, 1000});
        if (r[2] - r[0] != 850 || r[3] - r[1] != 478) throw new AssertionError("narrow monitor " + (r[2] - r[0]) + "x" + (r[3] - r[1]));
        // Left as it opened: kept, whatever window opened since (here a Mac's, 1902x1110, before
        // this iPhone one stopped): each window compares with its own opening size.
        int[][] iphoneShapes = {{530, 1110}, {1224, 592}};
        int[] monitor = {2560, 1440};
        int[] iphoneOpened = {1224, 592}, macOpened = {1902, 1110};
        if (DesktopShape.left(iphoneOpened, 1224, 592, iphoneShapes, monitor) != DesktopShape.KEEP)
            throw new AssertionError("unchanged window after a switch not kept");
        if (DesktopShape.left(macOpened, 1224, 592, iphoneShapes, monitor) == DesktopShape.SAVE)
            throw new AssertionError("another window's opening size taken for this one's");
        // Not known how it opened: a given shape is forgotten, any other size is the person's.
        if (DesktopShape.left(null, 530, 1110, iphoneShapes, monitor) != DesktopShape.FORGET)
            throw new AssertionError("given shape kept as chosen");
        if (DesktopShape.left(iphoneOpened, 600, 1200, iphoneShapes, monitor) != DesktopShape.SAVE)
            throw new AssertionError("resized window not saved");
        // Left in full screen (a resize from any size to the display's): not a size for the
        // window, so the one noted stays, the person's or none.
        if (DesktopShape.left(iphoneOpened, 2560, 1440, iphoneShapes, monitor) != DesktopShape.KEEP)
            throw new AssertionError("full screen saved as the window's size");
        if (DesktopShape.left(null, 2560, 1440, iphoneShapes, null) != DesktopShape.SAVE)
            throw new AssertionError("display not known: a size like any other");
        // Nothing to go by.
        if (DesktopShape.shaped(new int[] {0, 0, 0, 0}, 0, IPHONE, MONITOR) != null) throw new AssertionError("empty");
    }
}

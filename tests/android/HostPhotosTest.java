// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

final class HostPhotosTest {
    private static void eq(Object got, Object want, String label) {
        if (want == null ? got != null : !want.equals(got)) {
            throw new AssertionError(label + ": got " + got + ", want " + want);
        }
    }

    public static void main(String[] args) {
        // Basic allocation starts at 500APPLE and skips non-empty directories.
        Set<String> existing = new LinkedHashSet<>(Arrays.asList("101APPLE", "500APPLE", "501APPLE"));
        Set<String> nonEmpty = new LinkedHashSet<>(Arrays.asList("101APPLE", "500APPLE"));
        List<String> hosts = Arrays.asList("/storage/emulated/10/DCIM/Camera", "/storage/emulated/10/Pictures/");
        HostPhotosPlanner.Plan plan = HostPhotosPlanner.plan(true, hosts, existing, nonEmpty, Collections.emptyMap());
        eq(plan.cliSpecs(), Arrays.asList(
                "502APPLE=/storage/emulated/10/DCIM/Camera",
                "503APPLE=/storage/emulated/10/Pictures"
        ), "skips occupied 500APPLE and unowned empty 501APPLE");

        // Reuses owned empty stubs for the same host path.
        Map<String, String> owned = new LinkedHashMap<>();
        owned.put("/storage/emulated/10/DCIM/Camera", "502APPLE");
        owned.put("/storage/emulated/10/OldRemoved", "504APPLE");
        existing = new LinkedHashSet<>(Arrays.asList("502APPLE", "504APPLE", "505APPLE"));
        nonEmpty = Collections.emptySet();
        HostPhotosPlanner.Plan reuse = HostPhotosPlanner.plan(true, hosts, existing, nonEmpty, owned);
        eq(reuse.cliSpecs(), Arrays.asList(
                "502APPLE=/storage/emulated/10/DCIM/Camera",
                "500APPLE=/storage/emulated/10/Pictures"
        ), "reuses owned slot and allocates free slot");
        eq(reuse.obsoleteStubs, Collections.singleton("504APPLE"), "only obsolete owned empty slot removed");

        // Never mounts over a previously owned stub if it became non-empty.
        nonEmpty = Collections.singleton("502APPLE");
        HostPhotosPlanner.Plan avoid = HostPhotosPlanner.plan(true,
                Collections.singletonList("/storage/emulated/10/DCIM/Camera"), existing, nonEmpty, owned);
        eq(avoid.cliSpecs(), Collections.singletonList("500APPLE=/storage/emulated/10/DCIM/Camera"),
                "occupied previously owned stub is skipped");

        // Disabled mode removes only empty owned stubs, never unowned empty dirs.
        nonEmpty = Collections.emptySet();
        HostPhotosPlanner.Plan off = HostPhotosPlanner.plan(false, hosts, existing, nonEmpty, owned);
        eq(off.cliSpecs(), Collections.emptyList(), "disabled emits no mounts");
        eq(off.obsoleteStubs, new LinkedHashSet<>(Arrays.asList("502APPLE", "504APPLE")),
                "disabled removes only owned empty stubs");

        // Non-directory entries marked occupied are never selected as mount slots.
        Set<String> fileCollision = new LinkedHashSet<>(Collections.singletonList("500APPLE"));
        HostPhotosPlanner.Plan skipFile = HostPhotosPlanner.plan(true,
                Collections.singletonList("/storage/emulated/0/DCIM/Camera"),
                fileCollision, fileCollision, Collections.emptyMap());
        eq(skipFile.cliSpecs(), Collections.singletonList("501APPLE=/storage/emulated/0/DCIM/Camera"),
                "occupied non-directory entry skipped");

        // Round-trip owned serialization.
        Map<String, String> parsed = HostPhotosPlanner.parseOwned(HostPhotosPlanner.serializeOwned(plan.mounts));
        eq(parsed.get("/storage/emulated/10/DCIM/Camera"), "502APPLE", "parse round-trip 1");
        eq(parsed.get("/storage/emulated/10/Pictures"), "503APPLE", "parse round-trip 2");

        // Slot validation.
        eq(HostPhotosPlanner.isValidSlot("500APPLE"), true, "valid 500APPLE");
        eq(HostPhotosPlanner.isValidSlot("001APPLE"), false, "invalid leading zero");
        eq(HostPhotosPlanner.isValidSlot("50APPLE"), false, "invalid short");
        eq(HostPhotosPlanner.isValidSlot("500APPLEX"), false, "invalid long");

        testPrepareStubs();

        System.out.println("HostPhotosTest OK");
    }

    private static void testPrepareStubs() {
        try {
            File tmpRoot = Files.createTempDirectory("host-photos-test").toFile();
            try {
                // 1. Newly created stub fails chmod -> deleted, not published, not recorded.
                File dcim1 = new File(tmpRoot, "dcim1");
                File marker1 = new File(tmpRoot, "marker1.txt");
                AtomicReference<String> written1 = new AtomicReference<>("");
                HostPhotosPlanner.Plan plan1 = HostPhotosPlanner.plan(true,
                        Collections.singletonList("/storage/emulated/0/DCIM/Camera"),
                        Collections.emptySet(), Collections.emptySet(), Collections.emptyMap());
                List<String> specs1 = HostPhotosPlanner.prepareStubs(dcim1, marker1, true, plan1,
                        Collections.emptyMap(),
                        stub -> false,
                        (m, content) -> { written1.set(content); return true; });
                eq(specs1, Collections.emptyList(), "failed chmod emits no mounts");
                eq(new File(dcim1, "500APPLE").exists(), false, "failed new stub deleted");
                eq(written1.get(), "", "failed new stub not recorded");

                // 2. Previously owned empty stub fails chmod -> not published, dir kept, ownership retained.
                File dcim2 = new File(tmpRoot, "dcim2");
                File ownedStub = new File(dcim2, "502APPLE");
                if (!ownedStub.mkdirs()) throw new AssertionError("mkdir ownedStub failed");
                File marker2 = new File(tmpRoot, "marker2.txt");
                Map<String, String> owned2 = new LinkedHashMap<>();
                owned2.put("/storage/emulated/0/DCIM/Camera", "502APPLE");
                AtomicReference<String> written2 = new AtomicReference<>("");
                HostPhotosPlanner.Plan plan2 = HostPhotosPlanner.plan(true,
                        Collections.singletonList("/storage/emulated/0/DCIM/Camera"),
                        Collections.singleton("502APPLE"), Collections.emptySet(), owned2);
                List<String> specs2 = HostPhotosPlanner.prepareStubs(dcim2, marker2, true, plan2,
                        owned2,
                        stub -> false,
                        (m, content) -> { written2.set(content); return true; });
                eq(specs2, Collections.emptyList(), "transient chmod failure omits mount");
                eq(ownedStub.isDirectory(), true, "previously owned stub kept");
                eq(written2.get(), "502APPLE=/storage/emulated/0/DCIM/Camera\n",
                        "prior ownership retained on transient chmod failure");

                // 3. Failed marker write rolls back newly created stubs and preserves prior marker.
                File dcim3 = new File(tmpRoot, "dcim3");
                File marker3 = new File(tmpRoot, "marker3.txt");
                Files.write(marker3.toPath(), "504APPLE=/storage/emulated/0/Old\n".getBytes(StandardCharsets.UTF_8));
                HostPhotosPlanner.Plan plan3 = HostPhotosPlanner.plan(true,
                        Collections.singletonList("/storage/emulated/0/Pictures"),
                        Collections.emptySet(), Collections.emptySet(), Collections.emptyMap());
                List<String> specs3 = HostPhotosPlanner.prepareStubs(dcim3, marker3, true, plan3,
                        Collections.emptyMap(),
                        stub -> true,
                        (m, content) -> false);
                eq(specs3, Collections.emptyList(), "failed marker write emits no mounts");
                eq(new File(dcim3, "500APPLE").exists(), false, "new stub rolled back on marker write failure");
                eq(new String(Files.readAllBytes(marker3.toPath()), StandardCharsets.UTF_8),
                        "504APPLE=/storage/emulated/0/Old\n",
                        "previous marker preserved on write failure");

                // 4. Existing regular file at 500APPLE -> chmod never invoked, not published.
                File dcim4 = new File(tmpRoot, "dcim4");
                if (!dcim4.mkdirs()) throw new AssertionError("mkdir dcim4 failed");
                File collidingFile = new File(dcim4, "500APPLE");
                Files.write(collidingFile.toPath(), "user-file".getBytes(StandardCharsets.UTF_8));
                File marker4 = new File(tmpRoot, "marker4.txt");
                AtomicBoolean chmodCalled = new AtomicBoolean(false);
                HostPhotosPlanner.Plan directCollision = new HostPhotosPlanner.Plan(
                        Collections.singletonList(new HostPhotosPlanner.Mount("500APPLE", "/storage/emulated/0/DCIM/Camera")),
                        Collections.singleton("500APPLE"),
                        Collections.emptySet());
                List<String> specs4 = HostPhotosPlanner.prepareStubs(dcim4, marker4, true, directCollision,
                        Collections.emptyMap(),
                        stub -> { chmodCalled.set(true); return true; },
                        (m, content) -> true);
                eq(specs4, Collections.emptyList(), "regular file collision emits no mounts");
                eq(chmodCalled.get(), false, "chmod never called on regular file");
                eq(collidingFile.isFile(), true, "regular file untouched");
            } finally {
                deleteRec(tmpRoot);
            }
        } catch (IOException e) {
            throw new AssertionError("prepareStubs test failed", e);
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

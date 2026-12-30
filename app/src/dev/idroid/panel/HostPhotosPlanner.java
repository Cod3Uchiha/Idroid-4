// SPDX-License-Identifier: GPL-3.0-or-later

package dev.idroid.panel;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Pure-Java planner for non-colliding DCIM slot allocation and safe stub cleanup.
 * Kept free of Android imports so host JVM tests cover every boundary case.
 */
final class HostPhotosPlanner {
    static final int FIRST_SLOT = 500;
    static final int MAX_SLOT = 999;

    static final class Mount {
        final String slot;
        final String hostPath;

        Mount(String slot, String hostPath) {
            this.slot = slot;
            this.hostPath = hostPath;
        }

        String spec() {
            return slot + "=" + hostPath;
        }
    }

    static final class Plan {
        final List<Mount> mounts;
        final Set<String> createdStubs;   // slots to ensure exist as empty stubs
        final Set<String> obsoleteStubs;  // previously created empty stubs to remove

        Plan(List<Mount> mounts, Set<String> createdStubs, Set<String> obsoleteStubs) {
            this.mounts = mounts;
            this.createdStubs = createdStubs;
            this.obsoleteStubs = obsoleteStubs;
        }

        List<String> cliSpecs() {
            List<String> out = new ArrayList<>(mounts.size());
            for (Mount m : mounts) out.add(m.spec());
            return out;
        }
    }

    private HostPhotosPlanner() { }

    static boolean isValidSlot(String slot) {
        if (slot == null || slot.length() != 8) return false;
        if (slot.charAt(0) < '1' || slot.charAt(0) > '9') return false;
        if (slot.charAt(1) < '0' || slot.charAt(1) > '9') return false;
        if (slot.charAt(2) < '0' || slot.charAt(2) > '9') return false;
        return slot.endsWith("APPLE");
    }

    /**
     * Plans non-colliding NNNAPPLE slots starting from 500APPLE.
     *
     * Rules:
     * - An existing non-empty directory is NEVER mounted over, even if it was previously recorded
     *   in {@code ownedStubs}.
     * - Previously owned empty stubs are reused for the same hostPath to keep Photos indexing stable.
     * - Any existing empty directory NOT in {@code ownedStubs} is left untouched and skipped.
     * - When {@code enabled} is false, no mounts are emitted and only empty slots in
     *   {@code ownedStubs} are returned in {@code obsoleteStubs}.
     */
    static Plan plan(boolean enabled,
                     List<String> readableHostPaths,
                     Set<String> existingDirs,
                     Set<String> nonEmptyDirs,
                     Map<String, String> ownedStubsByHost) {
        Set<String> safeExisting = existingDirs == null ? Collections.emptySet() : existingDirs;
        Set<String> safeNonEmpty = nonEmptyDirs == null ? Collections.emptySet() : nonEmptyDirs;
        Map<String, String> safeOwned = ownedStubsByHost == null ? Collections.emptyMap() : ownedStubsByHost;

        if (!enabled) {
            Set<String> remove = new LinkedHashSet<>();
            for (String slot : safeOwned.values()) {
                if (isValidSlot(slot) && safeExisting.contains(slot) && !safeNonEmpty.contains(slot)) {
                    remove.add(slot);
                }
            }
            return new Plan(Collections.emptyList(), Collections.emptySet(), remove);
        }

        List<Mount> mounts = new ArrayList<>();
        Set<String> usedSlots = new LinkedHashSet<>();
        Set<String> created = new LinkedHashSet<>();
        Set<String> seenHosts = new LinkedHashSet<>();

        // Keep track of slots owned by any hostPath so we do not steal another host folder's stub.
        Set<String> allOwnedSlots = new LinkedHashSet<>();
        for (String s : safeOwned.values()) {
            if (isValidSlot(s)) allOwnedSlots.add(s);
        }

        int nextSlotNum = FIRST_SLOT;
        List<String> candidates = readableHostPaths == null ? Collections.emptyList() : readableHostPaths;
        for (String hostPath : candidates) {
            if (hostPath == null || !hostPath.startsWith("/") || hostPath.equals("/")) continue;
            String normalized = stripTrailingSlashes(hostPath);
            if (normalized.equals("/") || !seenHosts.add(normalized)) continue;

            String chosen = null;
            String prev = safeOwned.get(normalized);
            if (isValidSlot(prev) && !usedSlots.contains(prev) && !safeNonEmpty.contains(prev)) {
                chosen = prev;
            }
            if (chosen == null) {
                while (nextSlotNum <= MAX_SLOT) {
                    String candidate = nextSlotNum + "APPLE";
                    nextSlotNum++;
                    if (usedSlots.contains(candidate)) continue;
                    if (safeNonEmpty.contains(candidate)) continue;
                    if (safeExisting.contains(candidate) && !allOwnedSlots.contains(candidate)) continue;
                    if (allOwnedSlots.contains(candidate) && !candidate.equals(prev)) continue;
                    chosen = candidate;
                    break;
                }
            }
            if (chosen == null) break;
            usedSlots.add(chosen);
            created.add(chosen);
            mounts.add(new Mount(chosen, normalized));
        }

        Set<String> obsolete = new LinkedHashSet<>();
        for (String slot : allOwnedSlots) {
            if (!usedSlots.contains(slot) && safeExisting.contains(slot) && !safeNonEmpty.contains(slot)) {
                obsolete.add(slot);
            }
        }
        return new Plan(mounts, created, obsolete);
    }

    interface StubChmod {
        boolean chmod0755(File stub);
    }

    interface MarkerWriter {
        boolean writeAtomic(File marker, String content);
    }

    /**
     * Applies a planned DCIM stub layout while keeping ownership bookkeeping separate from the
     * mounts published to ikernel. Newly created stubs that fail verification are removed so no
     * untracked empty directory is left behind, and previously owned verified empty stubs keep
     * their ownership record on transient preparation errors.
     */
    static List<String> prepareStubs(File dcim, File marker, boolean enabled,
                                     Plan plan, Map<String, String> owned,
                                     StubChmod chmod, MarkerWriter writer) {
        Map<String, String> safeOwned = owned == null ? Collections.emptyMap() : owned;
        Set<String> retainedObsolete = new LinkedHashSet<>();
        for (String slot : plan.obsoleteStubs) {
            File stub = new File(dcim, slot);
            if (stub.isDirectory()) {
                String[] entries = stub.list();
                if (entries != null && entries.length == 0) {
                    if (!stub.delete() && stub.isDirectory()) {
                        retainedObsolete.add(slot);
                    }
                }
            }
        }

        if (!enabled) {
            if (retainedObsolete.isEmpty()) {
                marker.delete();
            } else {
                Map<String, String> leftover = new LinkedHashMap<>();
                for (Map.Entry<String, String> e : safeOwned.entrySet()) {
                    if (retainedObsolete.contains(e.getValue())) {
                        leftover.put(e.getKey(), e.getValue());
                    }
                }
                writer.writeAtomic(marker, serializeOwnedMap(leftover));
            }
            return Collections.emptyList();
        }

        List<File> newlyCreated = new ArrayList<>();
        List<Mount> verifiedMounts = new ArrayList<>();
        Map<String, String> nextOwned = new LinkedHashMap<>();
        for (Map.Entry<String, String> e : safeOwned.entrySet()) {
            if (retainedObsolete.contains(e.getValue())) {
                nextOwned.put(e.getKey(), e.getValue());
            }
        }

        for (Mount m : plan.mounts) {
            boolean wasOwned = m.slot.equals(safeOwned.get(m.hostPath));
            File stub = new File(dcim, m.slot);
            if (stub.exists() && !stub.isDirectory()) continue;
            boolean createdNow = false;
            if (!stub.exists()) {
                if (!stub.mkdirs()) continue;
                createdNow = true;
            }
            if (!stub.isDirectory()) {
                if (createdNow) stub.delete();
                continue;
            }
            String[] entries = stub.list();
            if (entries == null || entries.length != 0) {
                if (createdNow && (entries == null || entries.length == 0)) {
                    stub.delete();
                } else if (wasOwned && entries == null) {
                    nextOwned.put(m.hostPath, m.slot);
                }
                continue;
            }
            if (!chmod.chmod0755(stub)) {
                if (createdNow) {
                    stub.delete();
                } else if (wasOwned) {
                    nextOwned.put(m.hostPath, m.slot);
                }
                continue;
            }
            verifiedMounts.add(m);
            nextOwned.put(m.hostPath, m.slot);
            if (createdNow) newlyCreated.add(stub);
        }

        if (!writer.writeAtomic(marker, serializeOwnedMap(nextOwned))) {
            for (File stub : newlyCreated) {
                String[] entries = stub.list();
                if (entries != null && entries.length == 0) stub.delete();
            }
            return Collections.emptyList();
        }

        List<String> specs = new ArrayList<>(verifiedMounts.size());
        for (Mount m : verifiedMounts) specs.add(m.spec());
        return specs;
    }

    static String serializeOwnedMap(Map<String, String> ownedByHost) {
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : ownedByHost.entrySet()) {
            sb.append(e.getValue()).append('=').append(e.getKey()).append('\n');
        }
        return sb.toString();
    }

    static String serializeOwned(List<Mount> mounts) {
        StringBuilder sb = new StringBuilder();
        for (Mount m : mounts) {
            sb.append(m.slot).append('=').append(m.hostPath).append('\n');
        }
        return sb.toString();
    }

    static Map<String, String> parseOwned(String text) {
        Map<String, String> map = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) return map;
        String[] lines = text.split("\n");
        for (String line : lines) {
            int eq = line.indexOf('=');
            if (eq <= 0 || eq + 1 >= line.length()) continue;
            String slot = line.substring(0, eq).trim();
            String host = stripTrailingSlashes(line.substring(eq + 1).trim());
            if (isValidSlot(slot) && host.startsWith("/") && !host.equals("/")) {
                map.put(host, slot);
            }
        }
        return map;
    }

    static String stripTrailingSlashes(String path) {
        int end = path.length();
        while (end > 1 && path.charAt(end - 1) == '/') end--;
        return end == path.length() ? path : path.substring(0, end);
    }
}

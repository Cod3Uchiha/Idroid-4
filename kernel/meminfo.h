// SPDX-License-Identifier: GPL-3.0-or-later

// What /proc/meminfo says about the memory the system can hand out, in the terms Darwin's
// HOST_VM_INFO64 counts it.
//
// Darwin's free_count is memory that can be given out now: the free pages plus the pages it would
// take back without writing anything out (its speculative and purgeable pages). Linux's MemFree
// leaves out the reclaimable page cache, and on a phone that cache is most of the spare memory, so
// a guest told only MemFree hears "nearly out of memory" while the host has gigabytes to give: the
// guest's jetsam then kills apps that had room to run. The number reported is MemFree + Cached +
// Buffers + SReclaimable less Shmem, never more than MemTotal: shared memory is in Cached but no
// drop frees it, so it is reported as the occupied file-backed pages instead, and no page is
// counted in both.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>

namespace idroid::meminfo {

struct Counts {
  unsigned long long total_kb = 0;
  unsigned long long free_kb = 0;
  unsigned long long reclaimable_kb = 0;  // Cached + Buffers + SReclaimable
  unsigned long long shmem_kb = 0;        // Shmem, part of Cached: shared memory, not freeable
  unsigned long long active_kb = 0;
  unsigned long long inactive_kb = 0;
  unsigned long long wired_kb = 0;  // Unevictable + SUnreclaim + KernelStack + PageTables
  unsigned long long file_active_kb = 0;    // Active(file)
  unsigned long long file_inactive_kb = 0;  // Inactive(file)
  unsigned long long anon_kb = 0;           // Active(anon) + Inactive(anon)
  bool have_free = false, have_active = false, have_inactive = false;
};

// Reads the counts from a meminfo stream. Keys it does not know are skipped, and a missing key
// leaves its count at zero rather than failing the read.
inline Counts read(FILE* f) {
  Counts c;
  if (!f) return c;
  char line[128], key[32];
  unsigned long long kb = 0;
  while (fgets(line, sizeof line, f)) {
    if (sscanf(line, "%31s %llu", key, &kb) != 2) continue;
    if (!strcmp(key, "MemTotal:")) c.total_kb = kb;
    else if (!strcmp(key, "MemFree:")) { c.free_kb = kb; c.have_free = true; }
    else if (!strcmp(key, "Cached:") || !strcmp(key, "Buffers:") || !strcmp(key, "SReclaimable:"))
      c.reclaimable_kb += kb;
    else if (!strcmp(key, "Shmem:")) c.shmem_kb = kb;
    else if (!strcmp(key, "Active:")) { c.active_kb = kb; c.have_active = true; }
    else if (!strcmp(key, "Inactive:")) { c.inactive_kb = kb; c.have_inactive = true; }
    else if (!strcmp(key, "Unevictable:") || !strcmp(key, "SUnreclaim:") ||
             !strcmp(key, "KernelStack:") || !strcmp(key, "PageTables:"))
      c.wired_kb += kb;
    else if (!strcmp(key, "Active(file):")) c.file_active_kb = kb;
    else if (!strcmp(key, "Inactive(file):")) c.file_inactive_kb = kb;
    else if (!strcmp(key, "Active(anon):") || !strcmp(key, "Inactive(anon):")) c.anon_kb += kb;
  }
  return c;
}

// The active and inactive counts HOST_VM_INFO64 reports, in 16 KiB guest pages. The file cache is
// in free_count (see above), so it is taken out of these two: a page counted in both would let the
// guest's own numbers add up to more memory than the device has, and jetsam reads them together.
inline unsigned active_pages(const Counts& c) {
  const unsigned long long kb = c.active_kb > c.file_active_kb ? c.active_kb - c.file_active_kb : 0;
  return static_cast<unsigned>(kb / 16);
}

inline unsigned inactive_pages(const Counts& c) {
  const unsigned long long kb = c.inactive_kb > c.file_inactive_kb ? c.inactive_kb - c.file_inactive_kb : 0;
  return static_cast<unsigned>(kb / 16);
}

// The pages the host can give out now, in KiB: MemFree plus the reclaimable cache, less the
// shared memory in that cache. A tmpfs or memfd page (iDroid's own arena among them) is held by
// whoever mapped it and has no backing store to drop it to, so no drop can free it, and counting
// it as available would inflate what the host says it has.
inline unsigned long long available_kb(const Counts& c) {
  const unsigned long long reclaimable =
      c.reclaimable_kb > c.shmem_kb ? c.reclaimable_kb - c.shmem_kb : 0;
  return c.free_kb + reclaimable;
}

// The free count HOST_VM_INFO64 reports, in 16 KiB guest pages: what the host can give out now,
// never more than the memory it has.
inline unsigned free_pages(const Counts& c) {
  unsigned long long kb = available_kb(c);
  if (c.total_kb && kb > c.total_kb) kb = c.total_kb;
  return static_cast<unsigned>(kb / 16);
}

// The file-backed pages HOST_VM_INFO64 reports as occupied. The rest of the file cache is in
// free_count (see above), so the pages left to report here are the shared ones: they are
// file-backed, they are resident, and they are the part of the cache that cannot be given out.
inline unsigned shared_pages(const Counts& c) { return static_cast<unsigned>(c.shmem_kb / 16); }

// Fills the first `words` words of HOST_VM_INFO64's answer the way kernel/mig.cpp gives it: the
// counts above in 16 KiB guest pages, and the occupancy flag both legacy flavors refuse a reply
// without. Words this does not set stay zero, which is what the reply carried for them.
inline void fill_vm_stats(const Counts& c, int32_t* v, uint32_t words, bool* have_occupancy) {
  if (!v) return;
  for (uint32_t i = 0; i < words; ++i) v[i] = 0;
  if (words > 0) v[0] = static_cast<int32_t>(free_pages(c));
  if (words > 1) v[1] = static_cast<int32_t>(active_pages(c));
  if (words > 2) v[2] = static_cast<int32_t>(inactive_pages(c));
  if (words > 3) v[3] = static_cast<int32_t>(c.wired_kb / 16);
  if (words > 34) v[34] = static_cast<int32_t>(shared_pages(c));
  if (words > 35) v[35] = static_cast<int32_t>(c.anon_kb / 16);
  if (have_occupancy) *have_occupancy = c.have_free && c.have_active && c.have_inactive;
}

}  // namespace idroid::meminfo

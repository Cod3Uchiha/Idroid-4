// SPDX-License-Identifier: GPL-3.0-or-later

// What /proc/meminfo says about the memory the system can hand out, in the terms Darwin's
// HOST_VM_INFO64 counts it.
//
// Darwin's free_count is memory that can be given out now: the free pages plus the pages it would
// take back without writing anything out (its speculative and purgeable pages). Linux's MemFree
// leaves out the reclaimable page cache, and on a phone that cache is most of the spare memory, so
// a guest told only MemFree hears "nearly out of memory" while the host has gigabytes to give: the
// guest's jetsam then kills apps that had room to run. The number reported is MemFree + Cached +
// Buffers + SReclaimable, never more than MemTotal.
#pragma once

#include <cstdio>
#include <cstring>

namespace idroid::meminfo {

struct Counts {
  unsigned long long total_kb = 0;
  unsigned long long free_kb = 0;
  unsigned long long reclaimable_kb = 0;  // Cached + Buffers + SReclaimable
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

// The free count HOST_VM_INFO64 reports, in 16 KiB guest pages: what the host can give out now,
// never more than the memory it has.
inline unsigned free_pages(const Counts& c) {
  unsigned long long kb = c.free_kb + c.reclaimable_kb;
  if (c.total_kb && kb > c.total_kb) kb = c.total_kb;
  return static_cast<unsigned>(kb / 16);
}

}  // namespace idroid::meminfo

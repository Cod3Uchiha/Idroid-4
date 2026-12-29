// SPDX-License-Identifier: GPL-3.0-or-later

// The counters HOST_VM_INFO64 reports, read from /proc/meminfo. Kept out of kernel/mig.cpp so a
// host test can feed it a body instead of the machine's own.
//
// The counters Linux splits over more than one line (the four wired lines, the two file lines,
// the two anonymous lines) are summed in KiB and turned into 16 KiB guest pages once, at the end.
// Converting each line first and adding the pages loses the remainder of every line: a host whose
// four wired lines hold 4, 30, 8 and 12 KiB has 54 KiB wired, which is 3 guest pages, and adding
// one page per line rounded down reports 1.
#pragma once

#include <cstdint>
#include <cstdio>
#include <cstring>

namespace idroid::vmstats {

struct Sums {
  unsigned long long free_kb = 0;
  unsigned long long active_kb = 0;
  unsigned long long inactive_kb = 0;
  unsigned long long wired_kb = 0;
  unsigned long long file_kb = 0;
  unsigned long long anon_kb = 0;
  bool have_free = false, have_active = false, have_inactive = false;
};

// Reads the counters from a meminfo stream. Keys it does not know are skipped, and a missing key
// leaves its count at zero rather than failing the read.
inline Sums read(FILE* f) {
  Sums s;
  if (!f) return s;
  char line[128], key[32];
  unsigned long long kb = 0;
  while (fgets(line, sizeof line, f)) {
    if (sscanf(line, "%31s %llu", key, &kb) != 2) continue;
    if (!strcmp(key, "MemFree:")) { s.free_kb = kb; s.have_free = true; }
    else if (!strcmp(key, "Active:")) { s.active_kb = kb; s.have_active = true; }
    else if (!strcmp(key, "Inactive:")) { s.inactive_kb = kb; s.have_inactive = true; }
    else if (!strcmp(key, "Unevictable:") || !strcmp(key, "SUnreclaim:") ||
             !strcmp(key, "KernelStack:") || !strcmp(key, "PageTables:"))
      s.wired_kb += kb;
    else if (!strcmp(key, "Active(file):") || !strcmp(key, "Inactive(file):")) s.file_kb += kb;
    else if (!strcmp(key, "Active(anon):") || !strcmp(key, "Inactive(anon):")) s.anon_kb += kb;
  }
  return s;
}

// Fills the words of HOST_VM_INFO64's answer the way kernel/mig.cpp gives it: the counters in
// 16 KiB guest pages, and the occupancy flag both legacy flavors refuse a reply without. Words
// this does not set stay zero, which is what the reply carried for them.
inline void fill_words(const Sums& s, int32_t* v, uint32_t words, bool* have_occupancy) {
  if (!v) return;
  for (uint32_t i = 0; i < words; ++i) v[i] = 0;
  if (words > 0) v[0] = static_cast<int32_t>(s.free_kb / 16);
  if (words > 1) v[1] = static_cast<int32_t>(s.active_kb / 16);
  if (words > 2) v[2] = static_cast<int32_t>(s.inactive_kb / 16);
  if (words > 3) v[3] = static_cast<int32_t>(s.wired_kb / 16);
  if (words > 34) v[34] = static_cast<int32_t>(s.file_kb / 16);
  if (words > 35) v[35] = static_cast<int32_t>(s.anon_kb / 16);
  if (have_occupancy) *have_occupancy = s.have_free && s.have_active && s.have_inactive;
}

}  // namespace idroid::vmstats

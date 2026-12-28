// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of kernel/meminfo.h: the free count HOST_VM_INFO64 reports is what the host can give
// out now (MemFree plus the reclaimable cache), never more than it has.
#include "../../kernel/meminfo.h"

#include <cstdint>
#include <cstdio>
#include <cstring>

using idroid::meminfo::Counts;

static int failures = 0;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static Counts parse(const char* text) {
  FILE* f = fmemopen(const_cast<char*>(text), strlen(text), "r");
  Counts c = idroid::meminfo::read(f);
  fclose(f);
  return c;
}

int main() {
  // A phone that is mostly cache: 2 GB of it, 120 MB free. Darwin would call that over two
  // gigabytes available, and Linux's MemFree alone would say 120 MB. Cached covers the file
  // pages below it, as Linux's does: the cache is where those pages are counted.
  const char* cached = "MemTotal:        8000000 kB\n"
                       "MemFree:          120000 kB\n"
                       "Buffers:           20000 kB\n"
                       "Cached:          2000000 kB\n"
                       "SReclaimable:      80000 kB\n"
                       "Active:          3000000 kB\n"
                       "Inactive:        2000000 kB\n"
                       "Active(file):    1000000 kB\n"
                       "Inactive(file):   900000 kB\n"
                       "Active(anon):    2000000 kB\n"
                       "Inactive(anon):  1100000 kB\n"
                       "Unevictable:        4000 kB\n"
                       "SUnreclaim:        30000 kB\n"
                       "KernelStack:        8000 kB\n"
                       "PageTables:        12000 kB\n";
  const Counts c = parse(cached);
  check(c.total_kb == 8000000, "MemTotal is read");
  check(c.free_kb == 120000, "MemFree is read");
  check(c.reclaimable_kb == 2000000 + 20000 + 80000,
        "the reclaimable cache is Cached plus Buffers and SReclaimable");
  check(idroid::meminfo::free_pages(c) == (120000 + 2100000) / 16,
        "free_count is the free memory plus the reclaimable cache, in 16 KiB pages");
  check(c.reclaimable_kb - c.shmem_kb >= c.file_active_kb + c.file_inactive_kb,
        "the fixture's cache covers the file pages it reports, as Linux's does");
  check(c.active_kb == 3000000 && c.inactive_kb == 2000000, "the active and inactive totals are read");
  check(c.wired_kb == 4000 + 30000 + 8000 + 12000, "the wired count sums its four lines");
  check(c.file_active_kb == 1000000 && c.file_inactive_kb == 900000,
        "the file pages are read apart, active from inactive");
  check(c.anon_kb == 3100000, "the anonymous total is read");

  // The file cache is in free_count, so it is not also in active or inactive: a page counted in
  // both would let the guest's own numbers add up to more memory than the device has.
  check(idroid::meminfo::active_pages(c) == (3000000 - 1000000) / 16,
        "active_count leaves out the file pages that free_count already carries");
  check(idroid::meminfo::inactive_pages(c) == (2000000 - 900000) / 16,
        "inactive_count leaves out the file pages that free_count already carries");
  const unsigned long long sum_kb = static_cast<unsigned long long>(idroid::meminfo::free_pages(c)) * 16 +
                                    static_cast<unsigned long long>(idroid::meminfo::active_pages(c)) * 16 +
                                    static_cast<unsigned long long>(idroid::meminfo::inactive_pages(c)) * 16 +
                                    c.wired_kb;
  check(sum_kb <= c.total_kb, "free, active, inactive and wired never add up to more than MemTotal");

  // A phone whose cache is mostly shared memory: iDroid's own shared arena is a memfd, and a
  // tmpfs page is in Cached but no drop can free it. Counting it as available would hand the
  // guest more memory than the device has, and the pages it is held in would be reported twice.
  const char* shared = "MemTotal:        8000000 kB\n"
                       "MemFree:          200000 kB\n"
                       "Buffers:           20000 kB\n"
                       "Cached:          3000000 kB\n"
                       "Shmem:           1500000 kB\n"
                       "SReclaimable:      80000 kB\n"
                       "Active:          4000000 kB\n"
                       "Inactive:        2000000 kB\n"
                       "Active(file):    1200000 kB\n"
                       "Inactive(file):   900000 kB\n"
                       "Active(anon):    2000000 kB\n"
                       "Inactive(anon):  1000000 kB\n"
                       "Unevictable:       200000 kB\n"
                       "SUnreclaim:        30000 kB\n"
                       "KernelStack:        8000 kB\n"
                       "PageTables:        12000 kB\n";
  const Counts sh = parse(shared);
  check(sh.shmem_kb == 1500000, "Shmem is read");
  check(idroid::meminfo::available_kb(sh) == 200000 + (3000000 - 1500000) + 20000 + 80000,
        "the shared memory is not counted as memory the host can give out");
  check(idroid::meminfo::free_pages(sh) == (200000 + 1500000 + 20000 + 80000) / 16,
        "free_count leaves the shared memory out");
  check(idroid::meminfo::shared_pages(sh) == 1500000 / 16,
        "the shared pages are reported as the occupied file-backed pages");
  const unsigned long long sh_sum_kb =
      static_cast<unsigned long long>(idroid::meminfo::free_pages(sh)) * 16 +
      static_cast<unsigned long long>(idroid::meminfo::active_pages(sh)) * 16 +
      static_cast<unsigned long long>(idroid::meminfo::inactive_pages(sh)) * 16 +
      static_cast<unsigned long long>(idroid::meminfo::shared_pages(sh)) * 16 + sh.wired_kb;
  check(sh_sum_kb <= sh.total_kb,
        "with shared memory, free, active, inactive, the shared pages and wired stay within MemTotal");
  // What the first version answered: the whole cache available, the shared pages in it too.
  const unsigned long long naive_kb = sh.free_kb + sh.reclaimable_kb +
                                      static_cast<unsigned long long>(idroid::meminfo::active_pages(sh)) * 16 +
                                      static_cast<unsigned long long>(idroid::meminfo::inactive_pages(sh)) * 16 +
                                      static_cast<unsigned long long>(idroid::meminfo::shared_pages(sh)) * 16 +
                                      sh.wired_kb;
  check(naive_kb > sh.total_kb, "counting the shared memory as available would exceed MemTotal");

  // The reply itself: HOST_VM_INFO64's words, filled from the planted body rather than the
  // machine's own, so the binding kernel/mig.cpp uses is the one this checks.
  int32_t reply[40];
  bool occupancy = false;
  idroid::meminfo::fill_vm_stats(sh, reply, 40, &occupancy);
  check(reply[0] == static_cast<int32_t>(idroid::meminfo::free_pages(sh)), "word 0 is free_count");
  check(reply[1] == static_cast<int32_t>(idroid::meminfo::active_pages(sh)), "word 1 is active_count");
  check(reply[2] == static_cast<int32_t>(idroid::meminfo::inactive_pages(sh)), "word 2 is inactive_count");
  check(reply[3] == static_cast<int32_t>(sh.wired_kb / 16), "word 3 is wire_count");
  check(reply[34] == static_cast<int32_t>(idroid::meminfo::shared_pages(sh)), "word 34 is the shared pages");
  check(reply[35] == static_cast<int32_t>(sh.anon_kb / 16), "word 35 is the anonymous total");
  check(occupancy, "a body with the occupancy lines is a complete reply");
  check(reply[4] == 0 && reply[24] == 0 && reply[39] == 0,
        "the words this does not fill stay zero, as they did before");

  // A caller with room for fewer words gets fewer words, and the first four are still its own.
  int32_t short_reply[4] = {-1, -1, -1, -1};
  bool short_occupancy = false;
  idroid::meminfo::fill_vm_stats(sh, short_reply, 4, &short_occupancy);
  check(short_reply[0] == reply[0] && short_reply[3] == reply[3],
        "a short reply carries the same first words");

  // A host with almost nothing cached: free is nearly what MemFree says, and the count is not
  // inflated by a cache that is not there.
  const Counts plain = parse("MemTotal: 4000000 kB\nMemFree: 3000000 kB\nCached: 100000 kB\n");
  check(idroid::meminfo::free_pages(plain) == (3000000 + 100000) / 16,
        "a host with little cache reports close to MemFree");
  check(plain.have_active == false && plain.have_inactive == false,
        "a stream without the occupancy lines is not complete");
  bool incomplete = true;
  int32_t plain_reply[40];
  idroid::meminfo::fill_vm_stats(plain, plain_reply, 40, &incomplete);
  check(!incomplete, "and its reply is one the legacy flavors refuse");

  // The cap: a cache larger than the memory cannot make free_count exceed MemTotal.
  const Counts capped = parse("MemTotal: 1000000 kB\nMemFree: 900000 kB\nCached: 900000 kB\n");
  check(idroid::meminfo::free_pages(capped) == 1000000 / 16,
        "free_count never exceeds MemTotal");

  // Missing keys leave their counts at zero and the read does not fail.
  const Counts empty = parse("");
  check(empty.total_kb == 0 && empty.free_kb == 0 && empty.reclaimable_kb == 0,
        "an empty stream reads as zeroes");
  check(idroid::meminfo::free_pages(empty) == 0, "no memory read is no free memory");

  // Lines the parser does not know, and a malformed line, are skipped.
  const Counts odd = parse("Something: 123 kB\n"
                           "MemFree\n"
                           "MemTotal: 2000000 kB\n"
                           "MemFree:  500000 kB\n");
  check(odd.total_kb == 2000000 && odd.free_kb == 500000,
        "unknown and malformed lines are skipped, the known ones still read");

  if (failures) {
    fprintf(stderr, "%d failure(s)\n", failures);
    return 1;
  }
  printf("all meminfotest checks passed\n");
  return 0;
}

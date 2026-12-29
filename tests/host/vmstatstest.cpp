// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of kernel/vmstats.h: the counters HOST_VM_INFO64 reports, and the KiB that per-line
// conversion to 16 KiB guest pages throws away.
#include "../../kernel/vmstats.h"

#include <cstdint>
#include <cstdio>
#include <cstring>

using idroid::vmstats::Sums;

static int failures = 0;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static Sums parse(const char* text) {
  FILE* f = fmemopen(const_cast<char*>(text), strlen(text), "r");
  Sums s = idroid::vmstats::read(f);
  fclose(f);
  return s;
}

int main() {
  // The four wired lines hold 54 KiB together, the two file lines 16 KiB, the two anonymous
  // lines 40 KiB. None of the lines is a whole number of 16 KiB pages on its own.
  const char* body = "MemTotal:        8000000 kB\n"
                     "MemFree:          120016 kB\n"
                     "Active:          3000008 kB\n"
                     "Inactive:        2000000 kB\n"
                     "Active(file):         7 kB\n"
                     "Inactive(file):       9 kB\n"
                     "Active(anon):        13 kB\n"
                     "Inactive(anon):      27 kB\n"
                     "Unevictable:          4 kB\n"
                     "SUnreclaim:          30 kB\n"
                     "KernelStack:          8 kB\n"
                     "PageTables:          12 kB\n";
  const Sums s = parse(body);
  check(s.free_kb == 120016, "MemFree is read");
  check(s.wired_kb == 54, "the wired lines are summed in KiB");
  check(s.file_kb == 16, "the file lines are summed in KiB");
  check(s.anon_kb == 40, "the anonymous lines are summed in KiB");
  check(s.have_free && s.have_active && s.have_inactive, "a body with the occupancy lines is complete");

  int32_t reply[40];
  bool occupancy = false;
  idroid::vmstats::fill_words(s, reply, 40, &occupancy);
  check(reply[0] == 120016 / 16, "word 0 is free_count");
  check(reply[1] == 3000008 / 16, "word 1 is active_count");
  check(reply[2] == 2000000 / 16, "word 2 is inactive_count");
  check(reply[3] == 3, "word 3 is wire_count: 54 KiB is 3 pages, not one page per line");
  check(reply[34] == 1, "word 34 is the file pages: 16 KiB is one page");
  check(reply[35] == 2, "word 35 is the anonymous pages: 40 KiB is two pages");
  check(occupancy, "the reply is one the legacy flavors accept");

  // What converting each line first answers: every remainder is dropped, and the wired count is
  // two pages short of the memory the kernel says is wired.
  const int per_line_wired = 4 / 16 + 30 / 16 + 8 / 16 + 12 / 16;
  const int per_line_file = 7 / 16 + 9 / 16;
  const int per_line_anon = 13 / 16 + 27 / 16;
  check(per_line_wired == 1 && reply[3] == 3, "the wired count keeps the 32 KiB per-line loss drops");
  check(per_line_file == 0 && reply[34] == 1, "the file count keeps the 16 KiB per-line loss drops");
  check(per_line_anon == 1 && reply[35] == 2, "the anonymous count keeps the 24 KiB per-line loss drops");
  check(per_line_wired + per_line_file + per_line_anon == 2 && reply[3] + reply[34] + reply[35] == 6,
        "six pages where the per-line answer has two");

  // A body that is a whole number of pages reads the same either way: the fix only restores the
  // remainder, it does not change a count the kernel already rounded.
  const Sums exact = parse("MemFree: 16000 kB\nActive: 32000 kB\nInactive: 48000 kB\n"
                           "Unevictable: 16000 kB\nActive(file): 16000 kB\nActive(anon): 32000 kB\n");
  int32_t exact_reply[40];
  idroid::vmstats::fill_words(exact, exact_reply, 40, &occupancy);
  check(exact_reply[0] == 1000 && exact_reply[1] == 2000 && exact_reply[2] == 3000 &&
            exact_reply[3] == 1000 && exact_reply[34] == 1000 && exact_reply[35] == 2000,
        "whole pages read the same either way");

  // A body without the occupancy lines is one the legacy flavors refuse, and an empty body is
  // no memory rather than a failure.
  const Sums incomplete = parse("MemTotal: 4000000 kB\nMemFree: 3000000 kB\n");
  bool complete = true;
  int32_t incomplete_reply[40];
  idroid::vmstats::fill_words(incomplete, incomplete_reply, 40, &complete);
  check(!complete, "a stream without the occupancy lines is not a complete reply");
  const Sums empty = parse("");
  idroid::vmstats::fill_words(empty, incomplete_reply, 40, nullptr);
  check(incomplete_reply[0] == 0 && incomplete_reply[3] == 0, "an empty body fills a zero reply");

  // A short reply carries the same first words and no more.
  int32_t short_reply[4] = {-1, -1, -1, -1};
  idroid::vmstats::fill_words(s, short_reply, 4, nullptr);
  check(short_reply[0] == reply[0] && short_reply[3] == reply[3], "a short reply carries the same first words");

  if (failures) {
    fprintf(stderr, "%d failure(s)\n", failures);
    return 1;
  }
  printf("all vmstatstest checks passed\n");
  return 0;
}

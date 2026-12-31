// SPDX-License-Identifier: GPL-3.0-or-later

// kernel/cache_warm.h: which pages the first programs have in common, and that a parent's read of
// them maps them in its child.
#include "../../kernel/cache_warm.h"

#include <fcntl.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <set>
#include <string>

using namespace idroid;

namespace {

int g_failed;
#define CHECK(x) \
  do { \
    if (!(x)) printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #x), ++g_failed; \
  } while (0)

constexpr uint64_t kPage = cache_warm::kHostPage;

// A program that has these pages.
struct Has {
  const std::set<uint64_t>& pages;
  bool operator()(uint64_t at, size_t n, uint64_t* out) const {
    for (size_t i = 0; i < n; ++i) out[i] = pages.count(at + i * kPage) ? 1ull << 63 : 1ull << 61;
    return true;
  }
};

cache_warm::Pages g_pages;

uint64_t at(int i) { return reinterpret_cast<uint64_t>(g_pages.at[i].iov_base); }

void learning() {
  const vm::Range ranges[] = {{0x100000000, 0x100000000 + 70000 * kPage}, {0x200000000, 0x200000000 + 32 * kPage}};
  auto& p = g_pages;
  // A program with more than the list takes is not the first.
  std::set<uint64_t> large;
  for (uint64_t i = 0; i <= cache_warm::kMaxPages; ++i) large.insert(ranges[0].lo + i * cache_warm::kRun * kPage);
  cache_warm::learn(p, ranges, 2, Has{large});
  CHECK(p.programs == 0);

  // One page of each run of 16, whatever part of the run is there.
  std::set<uint64_t> first;
  for (uint64_t run = 0; run < 40; ++run)
    for (uint64_t k = run ? 0 : 3; k < 16; ++k) first.insert(ranges[0].lo + (run * 100 * 16 + k) * kPage);
  first.insert(ranges[1].lo + 31 * kPage);
  cache_warm::learn(p, ranges, 2, Has{first});
  CHECK(p.programs == 1 && p.count == 41);
  CHECK(at(0) == ranges[0].lo + 3 * kPage && at(1) == ranges[0].lo + 1600 * kPage);
  CHECK(at(40) == ranges[1].lo + 31 * kPage);
  CHECK(!cache_warm::ready(p));

  // Each later program strikes out what it lacks, and adds nothing.
  auto second = first;
  second.erase(ranges[0].lo + 1600 * kPage);
  second.insert(ranges[1].lo);
  cache_warm::learn(p, ranges, 2, Has{second});
  CHECK(p.programs == 2 && p.count == 40 && at(1) == ranges[0].lo + 3200 * kPage);
  // A pagemap that cannot be read is no program without pages.
  cache_warm::Pages unread;
  memset(static_cast<void*>(&unread), 0, sizeof unread);
  cache_warm::learn(unread, ranges, 2, [](uint64_t, size_t, uint64_t*) { return false; });
  CHECK(unread.programs == 0);

  while (p.programs < cache_warm::kPrograms) cache_warm::learn(p, ranges, 2, Has{second});
  CHECK(cache_warm::ready(p) && p.count == 40);
  cache_warm::learn(p, ranges, 2, Has{{}});  // done: the list stays
  CHECK(p.count == 40);
}

bool mapped_in(pid_t pid, uint64_t page) {
  char name[64];
  snprintf(name, sizeof name, "/proc/%d/pagemap", pid);
  const int fd = open(name, O_RDONLY | O_CLOEXEC);
  uint64_t entry = 0;
  const bool ok = fd >= 0 && pread(fd, &entry, 8, static_cast<off_t>(page / kPage * 8)) == 8;
  if (fd >= 0) close(fd);
  CHECK(ok);
  return entry >> 63;
}

void warming() {
  constexpr uint64_t kLen = 64 * cache_warm::kRun * kPage;
  const int fd = memfd_create("cachewarmtest", MFD_CLOEXEC);
  CHECK(fd >= 0 && ftruncate(fd, kLen) == 0);
  for (uint64_t at = 0; at < kLen; at += kPage) CHECK(pwrite(fd, "x", 1, static_cast<off_t>(at)) == 1);
  auto* m = static_cast<char*>(mmap(nullptr, kLen, PROT_READ, MAP_PRIVATE, fd, 0));
  CHECK(m != MAP_FAILED);
  auto& p = g_pages;
  p.count = 0;
  for (int i = 0; i < 64; ++i) p.at[p.count++] = {m + static_cast<uint64_t>(i) * cache_warm::kRun * kPage, 1};
  munmap(m + 10 * cache_warm::kRun * kPage, kPage);  // one the child has not
  const pid_t child = fork();
  if (child == 0) {
    pause();
    _exit(0);
  }
  CHECK(!mapped_in(child, at(5)));
  CHECK(cache_warm::warm(p, child));
  for (int i = 0; i < 64; ++i) CHECK(mapped_in(child, at(i)) == (i != 10));
  kill(child, SIGKILL);
  waitpid(child, nullptr, 0);
  CHECK(cache_warm::warm(p, child));  // gone: nothing to do, and no reason to stop for good
}

}  // namespace

int main() {
  learning();
  warming();
  printf(g_failed ? "%d FAILED\n" : "ok\n", g_failed);
  return g_failed != 0;
}

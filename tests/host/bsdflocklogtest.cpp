// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the flock diagnostic in kernel/bsd_fs.cpp: a lock that fails has to name the
// guest's own errno. host() has already turned the failure into Darwin numbering, and Darwin's
// EAGAIN is 35 where Linux's is 11 - Linux calls 35 EDEADLK, so a line that formats the host's
// number reports a deadlock for ordinary lock contention. The line is read back from a
// capturing logf, the way the kernel would write it.
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/file.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/darwin.h"
#include "../../kernel/trap.h"
#include "../../kernel/gen/trap_names.inc"

namespace idroid {
uint32_t g_log_mask = 0;
char g_exe_path[1024];
static char g_log[1024];
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(g_log, sizeof g_log, fmt, ap);
  va_end(ap);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}
}  // namespace idroid

namespace idroid::trap {
bool fs_call(Ctx& c, int n, const uint64_t* a, Sys* out);
}

using namespace idroid;
using namespace idroid::trap;
namespace d = idroid::darwin;

static int failures;
static void check(bool ok, const char* what) {
  if (!ok) { fprintf(stderr, "FAIL %s\n", what); ++failures; }
  else { printf("ok %s\n", what); }
}

static bool named(const char* s) { return strstr(g_log, s) != nullptr; }
static void forget() { g_log[0] = 0; }

int main() {
  char path[] = "/tmp/bsdflocklogtest-XXXXXX";
  const int holder = mkstemp(path);
  if (holder < 0) { perror("mkstemp"); return 1; }
  check(flock(holder, LOCK_EX) == 0, "the first descriptor holds the exclusive lock");

  const int second = open(path, O_RDWR);
  check(second >= 0, "a second descriptor opens the same file");

  Ctx c{nullptr, nullptr};
  Sys out;
  forget();
  uint64_t a[2] = {static_cast<uint64_t>(second), LOCK_EX | LOCK_NB};
  check(fs_call(c, gen::B_flock, a, &out), "flock reaches the kernel's handler");
  check(out.err == d::EAGAIN_, "the guest is told EAGAIN (35), not the host's number");
  check(g_log[0] != 0, "a failed lock writes one line");
  check(named("ikernel: lock: flock failed on"), "the line names the call and the failure");
  check(named("errno 35: EAGAIN"), "the line names the guest's errno 35 as EAGAIN");
  check(!named("EDEADLK"), "the line does not report a deadlock for lock contention");
  check(named(path), "the line names the file the lock failed on");

  forget();
  uint64_t unlock[2] = {static_cast<uint64_t>(holder), LOCK_UN};
  check(fs_call(c, gen::B_flock, unlock, &out) && out.err == 0, "unlocking succeeds");
  check(g_log[0] == 0, "a lock that succeeds writes no line");

  forget();
  uint64_t shared[2] = {static_cast<uint64_t>(second), LOCK_SH | LOCK_NB};
  check(fs_call(c, gen::B_flock, shared, &out) && out.err == 0, "the shared lock is taken once the exclusive one is gone");
  check(g_log[0] == 0, "a successful shared lock writes no line");

  close(second);
  close(holder);
  unlink(path);
  if (failures) { fprintf(stderr, "%d bsdflocklogtest checks failed\n", failures); return 1; }
  printf("all bsdflocklogtest checks passed\n");
  return 0;
}

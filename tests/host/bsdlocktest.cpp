// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of Darwin advisory record locks in kernel/bsd_lock.cpp:
// - F_GETLK (7), F_SETLK (8), F_SETLKW (9), F_SETLKWTIMEOUT (10)
// - F_OFD_SETLK (90), F_OFD_SETLKW (91), F_OFD_GETLK (92), F_OFD_SETLKWTIMEOUT (93)
// - Invalid lock type handling (EINVAL on valid fd, EBADF on invalid fd)
// - Timed lock XNU semantics (attempts acquisition before consulting timeout)
// - EFAULT propagation on copy_in/copy_out failure and address-overflow guard
// - Shared read lock coexistence, exclusive write conflicts, non-overlapping ranges,
//   unlocking, F_UNLCK queries matching XNU, and cross-process fork() contention.
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/bsd_lock.h"
#include "../../kernel/darwin.h"
#include "../../kernel/proc.h"
#include "../../kernel/threads.h"
#include "../../kernel/trap.h"

namespace idroid {

namespace {
bool g_fail_copy_in = false;
bool g_fail_copy_out = false;
int g_blocking_entries = 0;
int g_blocking_exits = 0;
}  // namespace

// kernel/bsd_lock.cpp logs a failed lock; the host build has no kernel log, so the last line is
// kept here and the tests read it.
static char g_last_log[512];
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(g_last_log, sizeof g_last_log, fmt, ap);
  va_end(ap);
}

namespace threads {
static void test_enter(bool* active) {
  *active = true;
  ++g_blocking_entries;
}
static void test_leave(bool active) {
  if (active) ++g_blocking_exits;
}
}  // namespace threads

namespace proc {
int32_t guest_pid_of(pid_t host_pid) {
  return host_pid > 0 ? static_cast<int32_t>(host_pid + 1000) : host_pid;
}
}  // namespace proc

namespace trap {
bool copy_in(void* dst, uint64_t src, size_t n) {
  if (g_fail_copy_in || src == 0 || src > UINT64_MAX - n || src >= 0x0000ffffffffffffull) return false;
  memcpy(dst, reinterpret_cast<const void*>(static_cast<uintptr_t>(src)), n);
  return true;
}
bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (g_fail_copy_out || dst == 0) return false;
  memcpy(reinterpret_cast<void*>(static_cast<uintptr_t>(dst)), src, n);
  return true;
}
}  // namespace trap

}  // namespace idroid

using namespace idroid;
namespace d = idroid::darwin;

struct DFlock {
  int64_t start;
  int64_t len;
  int32_t pid;
  int16_t type;
  int16_t whence;
};

struct DTimespec {
  int64_t sec;
  int64_t nsec;
};

struct DFlockTimeout {
  DFlock flock;
  DTimespec timeout;
};

static constexpr int kCmdGetLk = 7;
static constexpr int kCmdSetLk = 8;
static constexpr int kCmdSetLkW = 9;
static constexpr int kCmdSetLkWTimeout = 10;
static constexpr int kCmdOfdSetLk = 90;
static constexpr int kCmdOfdSetLkW = 91;
static constexpr int kCmdOfdGetLk = 92;
static constexpr int kCmdOfdSetLkWTimeout = 93;

static constexpr int16_t kRdLck = 1;
static constexpr int16_t kUnLck = 2;
static constexpr int16_t kWrLck = 3;

static int failures = 0;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

static uint64_t addr_of(const void* p) {
  return static_cast<uint64_t>(reinterpret_cast<uintptr_t>(p));
}

static int make_temp_file(char* path_out, size_t path_len) {
  snprintf(path_out, path_len, "/data/local/tmp/bsdlocktest.XXXXXX");
  int fd = mkstemp(path_out);
  if (fd < 0) {
    snprintf(path_out, path_len, "/tmp/bsdlocktest.XXXXXX");
    fd = mkstemp(path_out);
  }
  if (fd < 0) {
    const char* tmpdir = getenv("TMPDIR");
    if (tmpdir && *tmpdir) {
      snprintf(path_out, path_len, "%s/bsdlocktest.XXXXXX", tmpdir);
      fd = mkstemp(path_out);
    }
  }
  if (fd < 0) {
    fprintf(stderr, "FATAL: mkstemp failed: %s\n", strerror(errno));
    exit(2);
  }
  char buf[256];
  memset(buf, 'A', sizeof buf);
  (void)write(fd, buf, sizeof buf);
  return fd;
}

static void test_invalid_types_and_faults(int fd) {
  DFlock df{0, 16, 0, 99, SEEK_SET};
  auto r = trap::do_fcntl_lock(fd, kCmdSetLk, addr_of(&df));
  check(r.err == d::EINVAL_, "unknown lock type on valid fd returns EINVAL");

  r = trap::do_fcntl_lock(-1, kCmdSetLk, addr_of(&df));
  check(r.err == d::EBADF_, "unknown lock type on invalid fd returns EBADF");

  df.type = 0;
  r = trap::do_fcntl_lock(fd, kCmdSetLk, addr_of(&df));
  check(r.err == d::EINVAL_, "zero lock type does not unlock and returns EINVAL");

  r = trap::do_fcntl_lock(fd, kCmdSetLk, 0);
  check(r.err == d::EFAULT_, "null flock pointer returns EFAULT");

  df.type = kRdLck;
  g_fail_copy_in = true;
  r = trap::do_fcntl_lock(fd, kCmdSetLk, addr_of(&df));
  g_fail_copy_in = false;
  check(r.err == d::EFAULT_, "copy_in failure returns EFAULT");

  df = {0, 16, 0, kRdLck, SEEK_SET};
  g_fail_copy_out = true;
  r = trap::do_fcntl_lock(fd, kCmdOfdGetLk, addr_of(&df));
  g_fail_copy_out = false;
  check(r.err == d::EFAULT_, "copy_out failure on F_OFD_GETLK returns EFAULT");

  // Overflow guard for arg + sizeof(DFlock) on timed locks.
  r = trap::do_fcntl_lock(fd, kCmdSetLkWTimeout, UINT64_MAX - 4);
  check(r.err == d::EFAULT_, "overflowing timed lock arg returns EFAULT");
}

static void test_timed_lock_xnu_semantics(const char* path) {
  int fd1 = open(path, O_RDWR);
  int fd2 = open(path, O_RDWR);
  check(fd1 >= 0 && fd2 >= 0, "opened fds for timed lock XNU semantics test");

  // XNU attempts acquisition before consulting the timeout, so an uncontended lock
  // succeeds even when the timespec has negative or out-of-range fields.
  const DTimespec unusual[] = {
      {-1, 0},
      {0, -1},
      {0, 1000000000},
  };
  const int cmds[] = {kCmdSetLkWTimeout, kCmdOfdSetLkWTimeout};
  for (int cmd : cmds) {
    for (size_t i = 0; i < sizeof unusual / sizeof unusual[0]; ++i) {
      const int64_t off = 192 + static_cast<int64_t>(i) * 8;
      DFlockTimeout ft{{off, 4, 0, kWrLck, SEEK_SET}, unusual[i]};
      auto r = trap::do_fcntl_lock(fd1, cmd, addr_of(&ft));
      char msg[96];
      snprintf(msg, sizeof msg, "cmd %d acquires uncontended lock with timespec (%lld, %lld)",
               cmd, static_cast<long long>(unusual[i].sec),
               static_cast<long long>(unusual[i].nsec));
      check(r.err == 0, msg);
      DFlock un{off, 4, 0, kUnLck, SEEK_SET};
      trap::do_fcntl_lock(fd1, cmd == kCmdSetLkWTimeout ? kCmdSetLk : kCmdOfdSetLk, addr_of(&un));
    }
  }

  // Contended OFD lock with negative timeout expires immediately with ETIMEDOUT.
  DFlock hold{192, 16, 0, kWrLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd1, kCmdOfdSetLk, addr_of(&hold)).err == 0,
        "fd1 holds OFD write lock for negative timeout test");
  DFlockTimeout neg{{192, 16, 0, kWrLck, SEEK_SET}, {-1, 0}};
  const int before_neg = g_blocking_entries;
  check(trap::do_fcntl_lock(fd2, kCmdOfdSetLkWTimeout, addr_of(&neg)).err == d::ETIMEDOUT_ &&
            g_blocking_entries == before_neg,
        "contended F_OFD_SETLKWTIMEOUT with negative timeout returns ETIMEDOUT without sleeping");
  DFlock un{192, 16, 0, kUnLck, SEEK_SET};
  trap::do_fcntl_lock(fd1, kCmdOfdSetLk, addr_of(&un));

  close(fd1);
  close(fd2);
}

static void test_ofd_lock_semantics(const char* path) {
  int fd1 = open(path, O_RDWR);
  int fd2 = open(path, O_RDWR);
  check(fd1 >= 0 && fd2 >= 0, "opened two independent OFDs");

  // Acquire shared read lock on both OFDs.
  DFlock rd1{0, 32, 0, kRdLck, SEEK_SET};
  DFlock rd2{0, 32, 0, kRdLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd1, kCmdOfdSetLk, addr_of(&rd1)).err == 0, "OFD1 acquires shared read");
  check(trap::do_fcntl_lock(fd2, kCmdOfdSetLk, addr_of(&rd2)).err == 0, "OFD2 coexists with shared read");

  // Write lock on overlapping range fails with EAGAIN.
  DFlock wr2{16, 32, 0, kWrLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd2, kCmdOfdSetLk, addr_of(&wr2)).err == d::EAGAIN_,
        "OFD2 overlapping write lock returns EAGAIN");

  // Non-overlapping write lock succeeds.
  DFlock wr_far{64, 32, 0, kWrLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd2, kCmdOfdSetLk, addr_of(&wr_far)).err == 0,
        "OFD2 non-overlapping write lock succeeds");

  // F_OFD_GETLK with F_UNLCK maps to F_RDLCK (XNU behavior): reports writer conflict on [64,96).
  DFlock q_unlk{64, 32, 0, kUnLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd1, kCmdOfdGetLk, addr_of(&q_unlk)).err == 0 &&
            q_unlk.type == kWrLck && q_unlk.start == 64 && q_unlk.len == 32 && q_unlk.pid == -1,
        "F_OFD_GETLK with F_UNLCK reports conflicting writer with pid -1");

  // F_OFD_GETLK on free range returns F_UNLCK.
  DFlock q_free{128, 32, 0, kWrLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd1, kCmdOfdGetLk, addr_of(&q_free)).err == 0 && q_free.type == kUnLck,
        "F_OFD_GETLK on unlocked range reports F_UNLCK");

  // Timed OFD write lock on contended range times out with ETIMEDOUT.
  DFlockTimeout ft{{0, 32, 0, kWrLck, SEEK_SET}, {0, 10000000}};  // 10 ms
  timespec t0{}, t1{};
  clock_gettime(CLOCK_MONOTONIC, &t0);
  auto tr = trap::do_fcntl_lock(fd2, kCmdOfdSetLkWTimeout, addr_of(&ft));
  clock_gettime(CLOCK_MONOTONIC, &t1);
  const int64_t elapsed_ns = (t1.tv_sec - t0.tv_sec) * 1000000000LL + (t1.tv_nsec - t0.tv_nsec);
  check(tr.err == d::ETIMEDOUT_ && elapsed_ns >= 5000000LL,
        "F_OFD_SETLKWTIMEOUT returns ETIMEDOUT after waiting");

  // Zero timeout fails immediately when contended without sleeping.
  DFlockTimeout ft_zero{{0, 32, 0, kWrLck, SEEK_SET}, {0, 0}};
  const int before_zero = g_blocking_entries;
  check(trap::do_fcntl_lock(fd2, kCmdOfdSetLkWTimeout, addr_of(&ft_zero)).err == d::ETIMEDOUT_ &&
            g_blocking_entries == before_zero,
        "F_OFD_SETLKWTIMEOUT with zero timeout returns ETIMEDOUT without sleeping");

  // Unlock OFD1; now OFD2 can acquire write lock via timed command immediately.
  DFlock un1{0, 32, 0, kUnLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd1, kCmdOfdSetLk, addr_of(&un1)).err == 0, "OFD1 unlocks [0,32)");
  DFlockTimeout ft_ok{{0, 32, 0, kWrLck, SEEK_SET}, {1, 0}};
  check(trap::do_fcntl_lock(fd2, kCmdOfdSetLkWTimeout, addr_of(&ft_ok)).err == 0,
        "F_OFD_SETLKWTIMEOUT succeeds once conflict clears");

  // BlockingGuard tracking for F_OFD_SETLKW.
  const int before = g_blocking_entries;
  DFlock ok_w{160, 16, 0, kWrLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd1, kCmdOfdSetLkW, addr_of(&ok_w)).err == 0 &&
            g_blocking_entries == before + 1 && g_blocking_exits == g_blocking_entries,
        "F_OFD_SETLKW enters and exits BlockingGuard");

  close(fd1);
  close(fd2);
}

static void test_posix_fork_contention(const char* path) {
  int fd = open(path, O_RDWR);
  check(fd >= 0, "opened fd for POSIX fork test");

  DFlock wr{0, 64, 0, kWrLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd, kCmdSetLk, addr_of(&wr)).err == 0, "parent acquires POSIX write lock");

  pid_t child = fork();
  if (child == 0) {
    int cfd = open(path, O_RDWR);
    if (cfd < 0) _exit(10);
    DFlock q{0, 64, 0, kRdLck, SEEK_SET};
    auto r = trap::do_fcntl_lock(cfd, kCmdGetLk, addr_of(&q));
    if (r.err != 0 || q.type != kWrLck || q.pid != proc::guest_pid_of(getppid())) _exit(11);
    DFlock try_rd{0, 64, 0, kRdLck, SEEK_SET};
    if (trap::do_fcntl_lock(cfd, kCmdSetLk, addr_of(&try_rd)).err != d::EAGAIN_) _exit(12);
    DFlockTimeout ft{{0, 64, 0, kRdLck, SEEK_SET}, {0, 8000000}};  // 8 ms
    if (trap::do_fcntl_lock(cfd, kCmdSetLkWTimeout, addr_of(&ft)).err != d::ETIMEDOUT_) _exit(13);
    close(cfd);
    _exit(0);
  }
  int status = 0;
  waitpid(child, &status, 0);
  check(WIFEXITED(status) && WEXITSTATUS(status) == 0,
        "child sees parent guest pid via F_GETLK, gets EAGAIN and ETIMEDOUT");

  // Release and verify F_SETLKW acquires cleanly.
  DFlock un{0, 64, 0, kUnLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd, kCmdSetLk, addr_of(&un)).err == 0, "parent unlocks POSIX write lock");
  const int before = g_blocking_entries;
  DFlock rd{0, 64, 0, kRdLck, SEEK_SET};
  check(trap::do_fcntl_lock(fd, kCmdSetLkW, addr_of(&rd)).err == 0 &&
            g_blocking_entries == before + 1,
        "F_SETLKW acquires after unlock and enters BlockingGuard");

  close(fd);
}

// The name a failed lock prints has to be the Darwin one. The host's strerror() reads the number
// as a Linux errno, and the two disagree exactly where a lock fails: Darwin's EAGAIN is 35, which
// Linux calls EDEADLK, and Darwin's ETIMEDOUT is 60, which Linux calls ENOSTR.
static bool errno_named(int error, const char* want) {
  const char* got = trap::errno_name(error);
  return got != nullptr && strcmp(got, want) == 0;
}

static void test_errno_names() {
  check(errno_named(d::EAGAIN_, "EAGAIN"), "Darwin EAGAIN (35) is named EAGAIN, not the host's 35");
  check(errno_named(d::EDEADLK_, "EDEADLK"), "Darwin EDEADLK (11) is named EDEADLK");
  check(errno_named(d::EINTR_, "EINTR"), "Darwin EINTR (4) is named EINTR");
  check(errno_named(d::EBADF_, "EBADF"), "Darwin EBADF (9) is named EBADF");
  check(errno_named(d::ETIMEDOUT_, "ETIMEDOUT"), "Darwin ETIMEDOUT (60) is named ETIMEDOUT, not the host's 60");
  check(errno_named(d::ENOTSUP_, "ENOTSUP"), "Darwin ENOTSUP (45) is named ENOTSUP, not the host's 45");
  check(errno_named(d::ENOLCK_, "ENOLCK"), "Darwin ENOLCK (77) is named ENOLCK, not the host's 77");
  // Anything the table does not name prints as the number alone, never as a host name.
  check(trap::errno_name(0) == nullptr, "errno 0 has no name");
  check(trap::errno_name(9999) == nullptr, "errno 9999 has no name");
  check(trap::errno_name(d::EIO_) == nullptr, "a Darwin errno the table does not name has no name");
}

// The line a failed lock writes names the error the guest gets, not the host's number for it.
// Linux's EAGAIN is 11, and Darwin calls 11 EDEADLK, so a line built from the raw value sends a
// reader after the wrong fault: the guest is told EAGAIN and the log says EDEADLK.
static void test_log_names_the_guest_errno(const char* path) {
  // An OFD lock belongs to an open file description, so two descriptors conflict with each other
  // in one process.
  const int ofd_a = open(path, O_RDWR);
  const int ofd_b = open(path, O_RDWR);
  check(ofd_a >= 0 && ofd_b >= 0, "log test: opened two descriptors");
  DFlock ofd_hold = {0, 64, 0, kWrLck, SEEK_SET};
  check(trap::do_fcntl_lock(ofd_a, kCmdOfdSetLk, addr_of(&ofd_hold)).err == 0,
        "log test: the first descriptor holds an OFD write lock");
  DFlock ofd_clash = {0, 64, 0, kWrLck, SEEK_SET};
  g_last_log[0] = 0;
  check(trap::do_fcntl_lock(ofd_b, kCmdOfdSetLk, addr_of(&ofd_clash)).err == d::EAGAIN_,
        "log test: the OFD conflict fails with the guest's EAGAIN");
  check(strstr(g_last_log, "errno 35: EAGAIN") != nullptr,
        "log test: the line names errno 35 EAGAIN, the value the guest is given");
  check(strstr(g_last_log, "EDEADLK") == nullptr, "log test: the line does not call it EDEADLK");
  check(strstr(g_last_log, "F_OFD_SETLK ") != nullptr, "log test: the line names F_OFD_SETLK");
  close(ofd_a);
  close(ofd_b);

  // A POSIX record lock is held per process, so the conflict has to come from another one: the
  // child takes the lock and keeps it until the parent has read its own lines.
  const int fd = open(path, O_RDWR);
  check(fd >= 0, "log test: opened a descriptor for the POSIX case");
  int ready[2], done[2];
  if (pipe(ready) != 0 || pipe(done) != 0) {
    check(false, "log test: pipes for the child");
    close(fd);
    return;
  }
  const pid_t child = fork();
  if (child == 0) {
    close(ready[0]);
    close(done[1]);
    const int cfd = open(path, O_RDWR);
    DFlock w = {0, 64, 0, kWrLck, SEEK_SET};
    const bool took = cfd >= 0 && trap::do_fcntl_lock(cfd, kCmdSetLk, addr_of(&w)).err == 0;
    const char byte = took ? 1 : 0;
    (void)!write(ready[1], &byte, 1);
    char sink = 0;
    (void)!read(done[0], &sink, 1);  // hold the lock until the parent says it is done
    _exit(took ? 0 : 11);
  }
  close(ready[1]);
  close(done[0]);
  char byte = 0;
  check(read(ready[0], &byte, 1) == 1 && byte == 1, "log test: the child holds the write lock");

  DFlock clash = {0, 64, 0, kWrLck, SEEK_SET};
  g_last_log[0] = 0;
  check(trap::do_fcntl_lock(fd, kCmdSetLk, addr_of(&clash)).err == d::EAGAIN_,
        "log test: the conflicting POSIX lock fails with EAGAIN");
  check(strstr(g_last_log, "errno 35: EAGAIN") != nullptr,
        "log test: the POSIX line names errno 35 EAGAIN");
  check(strstr(g_last_log, "F_SETLK ") != nullptr, "log test: the POSIX line names F_SETLK");

  // A timed wait that runs out says ETIMEDOUT, and which command ran out.
  DFlockTimeout expired = {{0, 64, 0, kWrLck, SEEK_SET}, {0, 0}};
  g_last_log[0] = 0;
  check(trap::do_fcntl_lock(fd, kCmdSetLkWTimeout, addr_of(&expired)).err == d::ETIMEDOUT_,
        "log test: a timed wait on a held lock times out");
  check(strstr(g_last_log, "errno 60: ETIMEDOUT") != nullptr,
        "log test: the timeout line names ETIMEDOUT, the guest's value");
  check(strstr(g_last_log, "F_SETLKWTIMEOUT ") != nullptr,
        "log test: the timeout line names F_SETLKWTIMEOUT");

  (void)!write(done[1], "x", 1);
  close(done[1]);
  close(ready[0]);
  close(fd);
  int status = 0;
  waitpid(child, &status, 0);
  check(WIFEXITED(status) && WEXITSTATUS(status) == 0, "log test: the child held its lock and exited");
}

int main() {
  threads::t_constrained_worker = true;
  threads::g_blocking_enter = threads::test_enter;
  threads::g_blocking_leave = threads::test_leave;

  char path[256];
  int fd = make_temp_file(path, sizeof path);

  test_invalid_types_and_faults(fd);
  close(fd);

  test_errno_names();
  test_log_names_the_guest_errno(path);
  test_timed_lock_xnu_semantics(path);
  test_ofd_lock_semantics(path);
  test_posix_fork_contention(path);

  unlink(path);
  if (failures) {
    fprintf(stderr, "%d failure(s)\n", failures);
    return 1;
  }
  printf("all bsdlocktest checks passed\n");
  return 0;
}

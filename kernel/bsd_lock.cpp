// SPDX-License-Identifier: GPL-3.0-or-later

// fcntl's advisory record locks. Darwin and the host have the same lock model - a
// lock belongs to the process for the plain commands and to the open file description
// for the F_OFD_* ones - so each command is the host's fcntl with Darwin's struct
// flock converted. Only the owner pid a query reports is the guest's to say.
#include "bsd_lock.h"

#include <fcntl.h>
#include <sys/syscall.h>
#include <time.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <unistd.h>

#include "darwin.h"
#include "log.h"
#include "open_guard.h"
#include "proc.h"
#include "pthread_cancel.h"
#include "signals.h"
#include "threads.h"

namespace idroid::trap {

namespace d = idroid::darwin;

// The guest's name for the call that failed. The F_OFD_ commands are their own commands, not the
// POSIX ones under another name, and a timed wait is a command of its own too.
const char* lock_call_name(int cmd) {
  switch (cmd) {
    case 7: return "F_GETLK";
    case 8: return "F_SETLK";
    case 9: return "F_SETLKW";
    case 10: return "F_SETLKWTIMEOUT";
    case 90: return "F_OFD_SETLK";
    case 91: return "F_OFD_SETLKW";
    case 92: return "F_OFD_GETLK";
    case 93: return "F_OFD_SETLKWTIMEOUT";
    default: return "fcntl";
  }
}

const char* errno_name(int error) {
  switch (error) {
    case d::EAGAIN_: return "EAGAIN";
    case d::EDEADLK_: return "EDEADLK";
    case d::EINTR_: return "EINTR";
    case d::EBADF_: return "EBADF";
    case d::ETIMEDOUT_: return "ETIMEDOUT";
    case d::ENOTSUP_: return "ENOTSUP";
    case d::ENOLCK_: return "ENOLCK";
    default: return nullptr;
  }
}

void log_lock_failure(int fd, const char* call, int op, int error) {
  char link[64], path[512];
  snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
  const ssize_t n = readlink(link, path, sizeof path - 1);
  if (n > 0) path[n] = 0;
  const char* name = errno_name(error);
  if (name) {
    logf("ikernel: lock: %s failed on %s (fd %d, op 0x%x, errno %d: %s)", call, n > 0 ? path : "?",
         fd, op, error, name);
  } else {
    logf("ikernel: lock: %s failed on %s (fd %d, op 0x%x, errno %d)", call, n > 0 ? path : "?", fd,
         op, error);
  }
}

Sys do_fcntl_lock(int fd, int cmd, uint64_t arg) {
  // Darwin's struct flock: start, len, pid, type (1 read, 2 unlock, 3 write), whence.
  struct DFlock { int64_t start, len; int32_t pid; int16_t type, whence; } df;
  if (!copy_in(&df, arg, sizeof df)) return Sys::fail(d::EFAULT_);
  struct flock64 lf {};
  // An unknown type must never become an unlock. XNU also accepts
  // F_UNLCK in a query, where only a conflicting writer is reported.
  switch (df.type) {
    case 1: lf.l_type = F_RDLCK; break;
    case 2: lf.l_type = (cmd == 7 || cmd == 92) ? F_RDLCK : F_UNLCK; break;
    case 3: lf.l_type = F_WRLCK; break;
    default:
      if (fcntl(fd, F_GETFD) < 0) return Sys::fail(d::err(errno));
      return Sys::fail(d::EINVAL_);
  }
  lf.l_whence = df.whence;
  lf.l_start = df.start;
  lf.l_len = df.len;
  lf.l_pid = 0;
  int lcmd = cmd == 7 ? F_GETLK64 : cmd == 8 ? F_SETLK64 : cmd == 9 ? F_SETLKW64
           : cmd == 90 ? F_OFD_SETLK : cmd == 91 ? F_OFD_SETLKW : F_OFD_GETLK;
  if ((cmd == 8 || cmd == 9 || cmd == 10) && lf.l_type != F_UNLCK) {
    Hold guard(g_open_lock);
    g_record_locked = true;
  }
  if ((cmd == 90 || cmd == 91 || cmd == 93) && lf.l_type != F_UNLCK) note_description_lock(fd);
  if (cmd == 10 || cmd == 93) {
    // struct flocktimeout: the flock, then a timespec. Linux has no timed lock wait:
    // cap each sleep at 5 ms and count actual elapsed time since the first conflict.
    struct { int64_t sec, nsec; } to;
    if (arg > UINT64_MAX - sizeof df || !copy_in(&to, arg + sizeof df, sizeof to))
      return Sys::fail(d::EFAULT_);
    // Widen before scaling the guest's 64-bit seconds; keep sub-ms timeouts intact.
    const auto timeout_ns = static_cast<__int128>(to.sec) * 1000000000 + to.nsec;
    int64_t start_ns = -1;
    lcmd = cmd == 10 ? F_SETLK64 : F_OFD_SETLK;
    ThreadHost* th = current_thread();
    for (;;) {
      if (fcntl(fd, lcmd, &lf) == 0) return Sys::ok();
      if (errno != EAGAIN && errno != EACCES) {
        // The name and the guest's error are one value: the Darwin errno, which is what
        // errno_name() reads. A raw Linux EAGAIN is 11, and Darwin calls 11 EDEADLK.
        const int error = d::err(errno);
        log_lock_failure(fd, lock_call_name(cmd), lf.l_type, error);
        return Sys::fail(error);
      }
      timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      const int64_t ns = now.tv_sec * 1000000000LL + now.tv_nsec;
      if (start_ns < 0) start_ns = ns;
      const auto left = timeout_ns - (ns - start_ns);
      // A signal that is already pending is not a timeout: the guest was interrupted, and the
      // wait never ran out, so nothing is logged as one.
      if (thread_ending() || (th && guest_signal_has_pending(th))) return Sys::fail(d::EINTR_);
      if (left <= 0) {
        // A timeout is the guest's ETIMEDOUT, and the line says so: the guest's own assertion
        // carries no value to read.
        log_lock_failure(fd, lock_call_name(cmd), lf.l_type, d::ETIMEDOUT_);
        return Sys::fail(d::ETIMEDOUT_);
      }
      constexpr long kPollNs = 5000000;
      const timespec delay{0, left < kPollNs ? static_cast<long>(left) : kPollNs};
      int nr;
      {
        threads::BlockingGuard bg;
        nr = pthread_cancel::use_cancel_syscall()
                 ? static_cast<int>(pthread_cancel::raw_or_cancel(
                       SYS_nanosleep, reinterpret_cast<long>(&delay), 0))
                 : nanosleep(&delay, nullptr);
      }
      if (nr < 0) {
        if (errno != EINTR) return Sys::fail(d::err(errno));
        if (pthread_cancel::should_cancel_active(pthread_cancel::t_active_cancel_flags) ||
            thread_ending() || (th && guest_signal_has_pending(th)))
          return Sys::fail(d::EINTR_);
      }
    }
  }
  {
    const bool blocking = lcmd == F_SETLKW64 || lcmd == F_OFD_SETLKW;
    threads::BlockingGuard bg(blocking);
    int r = (blocking && pthread_cancel::use_cancel_syscall())
                ? static_cast<int>(pthread_cancel::raw_or_cancel(
                      SYS_fcntl, fd, lcmd, reinterpret_cast<long>(&lf)))
                : fcntl(fd, lcmd, &lf);
    if (r != 0) {
      const int error = d::err(errno);
      log_lock_failure(fd, lock_call_name(cmd), lf.l_type, error);
      return Sys::fail(error);
    }
  }
  if (cmd == 7 || cmd == 92) {
    df.type = lf.l_type == F_RDLCK ? 1 : lf.l_type == F_WRLCK ? 3 : 2;
    df.whence = lf.l_whence;
    df.start = lf.l_start;
    df.len = lf.l_len;
    // XNU reports the owner process's pid, and -1 for a lock it cannot name one for
    // (an OFD or flock lock). The host's pid is not the guest's.
    df.pid = lf.l_pid > 0 ? proc::guest_pid_of(lf.l_pid) : lf.l_pid;
    if (!copy_out(arg, &df, sizeof df)) return Sys::fail(d::EFAULT_);
  }
  return Sys::ok();
}

}  // namespace idroid::trap

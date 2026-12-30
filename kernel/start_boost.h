// SPDX-License-Identifier: GPL-3.0-or-later

// Fast cores for a program's start.
//
// Starting a program is some ten milliseconds of one thread that has no history of load: the
// host's scheduler puts it on a slow core, at a low frequency, and it is over before that
// changes. For a short window around fork and exec the thread asks for the most capable CPU
// (a utilization clamp). Unlike an affinity this is a wish: with every fast core busy, the
// thread runs on another one.
//
// Measured on a Snapdragon 888: /usr/bin/true from sh, 36 ms without and 10 ms with; eight
// shells doing so at once, 28 % faster.
#pragma once

#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>

namespace idroid::start_boost {

constexpr int64_t kForkNs = 50 * 1000000LL;   // the parent, and its child until it execs
constexpr int64_t kExecNs = 300 * 1000000LL;  // dyld and the program's first work

// struct sched_attr of Linux (include/uapi/linux/sched/types.h).
struct SchedAttr {
  uint32_t size, policy;
  uint64_t flags;
  int32_t nice;
  uint32_t priority;
  uint64_t runtime, deadline, period;
  uint32_t util_min, util_max;
};

inline long sys_clamp(uint32_t util_min) {
  SchedAttr a{};
  a.size = sizeof a;
  a.flags = 0x08 | 0x10 | 0x20;  // KEEP_POLICY | KEEP_PARAMS | UTIL_CLAMP_MIN
  a.util_min = util_min;
  return syscall(SYS_sched_setattr, 0, &a, 0);
}

inline int64_t sys_now() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000000000LL + ts.tv_nsec;
}

// (Replaced by the unit test.)
inline long (*g_clamp)(uint32_t) = sys_clamp;
inline int64_t (*g_now)() = sys_now;

// A host without utilization clamps refuses the first one: no other is tried.
inline std::atomic<bool> g_refused{false};
inline thread_local int64_t t_until = 0;  // 0: this thread has no clamp

inline bool active() { return t_until != 0; }

inline void end() {
  if (!active()) return;
  g_clamp(0);
  t_until = 0;
}

// Begins this thread's window, or makes it last at least this long from now. A fork's child
// inherits the clamp and the window both.
inline void begin(int64_t ns) {
  if (g_refused.load(std::memory_order_relaxed)) return;
  if (!active() && g_clamp(1024) != 0) {
    g_refused.store(true, std::memory_order_relaxed);
    return;
  }
  const int64_t until = g_now() + ns;
  if (until > t_until) t_until = until;
}

inline void tick() {
  if (active() && g_now() >= t_until) end();
}

// Around pthread_create: a new thread would inherit the clamp and nothing would end it.
class ThreadGuard {
 public:
  ThreadGuard() : dropped_(active()) {
    if (dropped_) g_clamp(0);
  }
  ~ThreadGuard() {
    if (dropped_ && g_clamp(1024) != 0) t_until = 0;
  }
  ThreadGuard(const ThreadGuard&) = delete;
  ThreadGuard& operator=(const ThreadGuard&) = delete;

 private:
  const bool dropped_;
};

}  // namespace idroid::start_boost

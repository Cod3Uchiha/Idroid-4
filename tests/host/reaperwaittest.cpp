// SPDX-License-Identifier: GPL-3.0-or-later

// The bound on the child reaper's wait: a pass is where pid 1 samples the host's memory
// pressure, so no pass may wait for the next fork or exit.
#include <cstdint>
#include <cstdio>

#include "../../kernel/reaper_wait.h"

using idroid::reaper::wait_ns;

namespace {

int g_fails;

void check(bool ok, const char* what) {
  printf("  %-64s %s\n", what, ok ? "ok" : "FAIL");
  if (!ok) ++g_fails;
}

constexpr int64_t kIdle = 1000000000;  // one second
constexpr int64_t kRetry = 1000000;    // one millisecond

}  // namespace

int main() {
  // The bug: a quiet host, nothing pending, waited with no timeout at all (-1), so the next
  // pass came only when a guest process forked or exited.
  check(wait_ns(false, false, kRetry, kIdle) == kIdle, "nothing pending still wakes in a second");
  check(wait_ns(false, true, kRetry, kIdle) == kIdle, "an exit with nothing pending wakes in a second");
  check(wait_ns(true, false, kRetry, kIdle) == kIdle, "a pending spawn wakes in a second");
  check(wait_ns(true, true, kRetry, kIdle) == kRetry, "an exiting child is looked at again at once");
  check(wait_ns(true, true, kIdle / 2, kIdle) == kIdle / 2, "a retry under the idle bound is kept");
  check(wait_ns(true, true, kIdle * 4, kIdle) == kIdle, "a retry over the idle bound is clamped");

  // Whatever the state, the wait is bounded: no combination returns a timeout that means
  // "no timeout" to the futex wait.
  bool bounded = true;
  for (int c = 0; c < 2; ++c)
    for (int e = 0; e < 2; ++e) {
      const int64_t ns = wait_ns(c != 0, e != 0, kRetry, kIdle);
      if (ns < 0 || ns > kIdle) bounded = false;
    }
  check(bounded, "every state waits at most a second, and never without a timeout");

  // Defensive: a nonsense bound is a zero wait, not an infinite one.
  check(wait_ns(false, false, -5, -5) == 0, "a negative bound is no wait at all");

  printf("reaperwaittest: %s\n", g_fails ? "FAIL" : "PASS");
  return g_fails ? 1 : 0;
}

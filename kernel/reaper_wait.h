// SPDX-License-Identifier: GPL-3.0-or-later

// How long the child reaper may sleep between passes (proc.cpp: reap_children).
//
// A pass is not only about children: pid 1 samples the host's memory pressure on every pass
// (shed_under_pressure), and that sample is what the guest reads as kern.memorystatus_level,
// vm.memory_pressure and kern.memorystatus_vm_pressure_level. Waiting without a bound on a
// quiet host therefore froze the number the guest was given: no fork and no exit meant no pass,
// so the level stayed at whatever the last child event saw.
#pragma once

#include <cstdint>

namespace idroid::reaper {

// The timeout for the next pass. Short while a spawn is pending, shorter still while a child is
// exiting, and never longer than idle_ns: never -1, which is no timeout at all.
inline int64_t wait_ns(bool children, bool exiting, int64_t retry_ns, int64_t idle_ns) {
  if (retry_ns < 0) retry_ns = 0;
  if (idle_ns < 0) idle_ns = 0;
  if (children && exiting) return retry_ns < idle_ns ? retry_ns : idle_ns;
  return idle_ns;
}

}  // namespace idroid::reaper

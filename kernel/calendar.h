// SPDX-License-Identifier: GPL-3.0-or-later

// The time of day set by the host. XNU tells whoever asked with host_request_notification
// (mach/host_notify.h) when the calendar clock is set: libdispatch, which then programs its
// timers for a time of day (dispatch_walltime) again.
#pragma once
#include <cstdint>

namespace idroid::calendar {

// host_request_notification's notify_type.
inline constexpr int kChange = 0;  // HOST_NOTIFY_CALENDAR_CHANGE: set, or back from sleep
inline constexpr int kSet = 1;     // HOST_NOTIFY_CALENDAR_SET: set
inline constexpr int kTypes = 2;
inline constexpr uint32_t kReplyId = 950;  // HOST_CALENDAR_CHANGED_REPLYID; _SET_ is the next

// Watches the host's clock for the whole system: in the first process, before the guest runs.
void watch();

}  // namespace idroid::calendar

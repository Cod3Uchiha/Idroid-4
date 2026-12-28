// SPDX-License-Identifier: GPL-3.0-or-later

// Instructions the translator (cpu.h) does not know, done one at a time.
#pragma once

#include "guest_context.h"

namespace idroid {
struct ThreadHost;
}

namespace idroid::isa_compat {

// The instruction at the guest's pc: false when it is none of these, and changes nothing.
bool emulate(ThreadHost* th, GuestContext* uc);

}  // namespace idroid::isa_compat

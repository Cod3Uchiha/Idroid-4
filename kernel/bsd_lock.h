// SPDX-License-Identifier: GPL-3.0-or-later

// fcntl's advisory record locks.
#pragma once
#include <cstdint>

#include "trap.h"

namespace idroid::trap {

// The fcntl commands that lock: F_GETLK, F_SETLK, F_SETLKW, F_SETLKWTIMEOUT and their
// F_OFD_* variants. arg is the guest address of Darwin's struct flock (struct
// flocktimeout for the timed ones).
Sys do_fcntl_lock(int fd, int cmd, uint64_t arg);

// One line naming the file and the errno when a lock on it fails. The guest's own
// assertion cannot: bird's "Unable to lock file at path ..." carries Apple's literal
// "{errno}d" instead of the value, and the descriptor alone names nothing afterwards.
void log_lock_failure(int fd, const char* call, int op, int error);

}  // namespace idroid::trap

// SPDX-License-Identifier: GPL-3.0-or-later

#pragma once

#include <sys/resource.h>

#include <cstdint>

namespace idroid::fileport {

// High host descriptors must fit before log initialization and the first fork.
inline constexpr int kPrivate = 2000;
inline constexpr rlim_t kOpenFiles = 32768;
bool raise_open_files(rlimit& was, rlimit& now);
bool is_endpoint(int fd);
bool is_internal_fd(int fd);
// Makes fd, opened before the first guest fork, one more endpoint every task inherits: moves it
// to kPrivate or above, out of the guest's reach. Its number there, or -1 with errno set.
// For one caller (fsevents::init): only the last fd given is remembered as an endpoint.
int add_endpoint(int fd);

// Called once before the first guest fork. Without try_pidfd every file is taken from the relay.
void init(bool try_pidfd = true);
void before_fork();
void after_fork(bool child);
void collect();

// Keep an open file description for a Mach fileport, or return 0 with errno set. Until
// share it lasts only as long as this process (but for a regular file in an inherited queue).
// Call share once the port exists: a process killed before has then left nothing for ever, and
// one killed later leaves a port, whose end is port_gone. If share fails (errno set), end the port.
uint64_t keep(int fd);
bool share(uint64_t key);
// Another file has taken this descriptor's place (dup3). If it is a port's, the port has that file now.
void replaced(int fd);
// During single-threaded SETEXEC, receive queued regular files directly
// into the already vacated slot to preserve POSIX record locks.
int copy(uint64_t key, bool* duplicated = nullptr, int exec_slot = -1);
void port_gone(uint64_t key);
// The last right to a port goes, and port_gone will follow. Should this process be killed before
// that is done, whoever collects it does the rest (finish_ended).
void ending(uint64_t key);
void finish_ended();

}  // namespace idroid::fileport

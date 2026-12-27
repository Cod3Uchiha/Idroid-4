// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef IDROID_PKG_SPAWN_H
#define IDROID_PKG_SPAWN_H

#include <fcntl.h>
#include <signal.h>
#include <spawn.h>
#include <unistd.h>

#ifdef __cplusplus
extern "C" {
#endif

// Relocates *fd above minFd (with FD_CLOEXEC) so posix_spawn_file_actions_adddup2 and
// posix_spawn_file_actions_addclose on parent pipe endpoints never collide with or close
// forwarded child descriptors (STDIN=0, STDOUT=1, STDERR=2, APT::Status-Fd=5, APT::Keep-Fds=6).
static inline int pkgRelocateFdAbove(int* fd, int minFd) {
  if (!fd || *fd < 0 || *fd > minFd) return 0;
  int moved = fcntl(*fd, F_DUPFD_CLOEXEC, minFd + 1);
  if (moved < 0) return -1;
  close(*fd);
  *fd = moved;
  return 0;
}

static inline int pkgRelocatePipeAbove(int p[2], int minFd) {
  if (!p) return 0;
  if (pkgRelocateFdAbove(&p[0], minFd) != 0) return -1;
  if (pkgRelocateFdAbove(&p[1], minFd) != 0) return -1;
  return 0;
}

// posix_spawn for a caller on a dispatch worker, which has almost every signal blocked: the child
// would keep that mask, and a shell that waits for SIGCHLD would wait for ever. It starts with none.
static inline int pkgSpawn(pid_t* pid, const char* path, const posix_spawn_file_actions_t* actions,
                           char* const argv[], char* const envp[]) {
  posix_spawnattr_t attr;
  int err = posix_spawnattr_init(&attr);
  if (err) return err;
  sigset_t none;
  sigemptyset(&none);
  err = posix_spawnattr_setsigmask(&attr, &none);
  if (!err) err = posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSIGMASK);
  if (!err) err = posix_spawn(pid, path, actions, &attr, argv, envp);
  posix_spawnattr_destroy(&attr);
  return err;
}

#ifdef __cplusplus
}
#endif

#endif  // IDROID_PKG_SPAWN_H

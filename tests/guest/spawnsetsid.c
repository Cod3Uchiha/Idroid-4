// SPDX-License-Identifier: GPL-3.0-or-later

// Synchronous POSIX_SPAWN_SETSID (0x400, XNU bsd/sys/spawn.h): verifies across 20 tight
// iterations (zero sleep) that getsid(child)==child, getpgid(child)==child, immediate
// kill(-child, SIGTERM), POSIX_SPAWN_SETSID|POSIX_SPAWN_SETPGROUP, POSIX_SPAWN_SETEXEC,
// and POSIX_SPAWN_SETSID|POSIX_SPAWN_START_SUSPENDED all match XNU.
#include <assert.h>
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef POSIX_SPAWN_SETSID
#define POSIX_SPAWN_SETSID 0x0400  // XNU bsd/sys/spawn.h
#endif

extern char** environ;

static int child_hold(void) {
  char b = 0;
  ssize_t n;
  do { n = read(STDIN_FILENO, &b, 1); } while (n < 0 && errno == EINTR);
  pid_t pid = getpid();
  return (getsid(0) == pid && getpgrp() == pid) ? 42 : 43;
}

static int child_check(void) {
  pid_t pid = getpid();
  return (getsid(0) == pid && getpgrp() == pid) ? 42 : 43;
}

static int spawn_hold(const char* prog, pid_t* pid, int* write_fd, short flags,
                      int with_pgroup, pid_t pgroup) {
  int pfd[2];
  assert(pipe(pfd) == 0);
  posix_spawn_file_actions_t fa;
  assert(posix_spawn_file_actions_init(&fa) == 0);
  assert(posix_spawn_file_actions_addclose(&fa, pfd[1]) == 0);
  assert(posix_spawn_file_actions_adddup2(&fa, pfd[0], STDIN_FILENO) == 0);
  if (pfd[0] != STDIN_FILENO) assert(posix_spawn_file_actions_addclose(&fa, pfd[0]) == 0);

  posix_spawnattr_t attr;
  assert(posix_spawnattr_init(&attr) == 0);
  if (with_pgroup) assert(posix_spawnattr_setpgroup(&attr, pgroup) == 0);
  assert(posix_spawnattr_setflags(&attr, flags) == 0);

  char* args[] = {(char*)prog, "--hold", NULL};
  int err = posix_spawn(pid, prog, &fa, &attr, args, environ);
  posix_spawnattr_destroy(&attr);
  posix_spawn_file_actions_destroy(&fa);
  close(pfd[0]);
  if (err != 0) {
    close(pfd[1]);
    *write_fd = -1;
  } else {
    *write_fd = pfd[1];
  }
  return err;
}

int main(int argc, char** argv) {
  if (argc > 1 && !strcmp(argv[1], "--hold")) return child_hold();
  if (argc > 1 && !strcmp(argv[1], "--check")) return child_check();

  const char* prog = argv[0];
  pid_t self_sid = getsid(0);

  // 1. 20 tight iterations: immediate getsid(child)==child and getpgid(child)==child (zero sleep).
  for (int i = 0; i < 20; ++i) {
    pid_t child = -1;
    int wfd = -1;
    int err = spawn_hold(prog, &child, &wfd, POSIX_SPAWN_SETSID, 0, 0);
    assert(err == 0 && child > 0);
    pid_t sid = getsid(child);
    pid_t pgid = getpgid(child);
    assert(sid == child);
    assert(pgid == child);
    assert(sid != self_sid);
    assert(kill(-child, 0) == 0);
    close(wfd);
    int st = 0;
    assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 42);
  }

  // 2. 20 tight iterations: immediate kill(-child, SIGTERM) targeting child's new process group.
  for (int i = 0; i < 20; ++i) {
    pid_t child = -1;
    int wfd = -1;
    int err = spawn_hold(prog, &child, &wfd, POSIX_SPAWN_SETSID, 0, 0);
    assert(err == 0 && child > 0);
    assert(kill(-child, SIGTERM) == 0);
    int st = 0;
    assert(waitpid(child, &st, 0) == child && WIFSIGNALED(st) && WTERMSIG(st) == SIGTERM);
    close(wfd);
  }

  // 3. POSIX_SPAWN_SETSID | POSIX_SPAWN_START_SUSPENDED: session active while suspended,
  //    resumed via kill(-child, SIGCONT) on the child's new process group.
  for (int i = 0; i < 5; ++i) {
    pid_t child = -1;
    int wfd = -1;
    int err = spawn_hold(prog, &child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_START_SUSPENDED, 0, 0);
    assert(err == 0 && child > 0);
    assert(getsid(child) == child);
    assert(getpgid(child) == child);
    assert(kill(-child, 0) == 0);
    assert(kill(-child, SIGCONT) == 0);
    close(wfd);
    int st = 0;
    assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 42);
  }

  // 4. POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP combinations.
  {
    pid_t child = -1;
    int wfd = -1;
    assert(spawn_hold(prog, &child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP, 1, 0) ==
           EPERM);
    assert(spawn_hold(prog, &child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP, 1, -1) ==
           EINVAL);
    assert(spawn_hold(prog, &child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP, 1, 999999) ==
           EPERM);
    assert(spawn_hold(prog, &child, &wfd, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETPGROUP, 1,
                      getpgrp()) == 0);
    assert(child > 0 && getsid(child) == child && getpgid(child) == child);
    close(wfd);
    int st = 0;
    assert(waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 42);
  }

  // 5. POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC: succeeds as non-leader, SIGKILL as leader.
  {
    pid_t p = fork();
    assert(p >= 0);
    if (p == 0) {
      posix_spawnattr_t attr;
      posix_spawnattr_init(&attr);
      posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC);
      char* args[] = {(char*)prog, "--check", NULL};
      int err = posix_spawn(NULL, prog, NULL, &attr, args, environ);
      _exit(err ? err : 99);
    }
    int st = 0;
    assert(waitpid(p, &st, 0) == p && WIFEXITED(st) && WEXITSTATUS(st) == 42);

    p = fork();
    assert(p >= 0);
    if (p == 0) {
      if (setpgid(0, 0) != 0) _exit(100);
      posix_spawnattr_t attr;
      posix_spawnattr_init(&attr);
      posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID | POSIX_SPAWN_SETEXEC);
      char* args[] = {(char*)prog, "--check", NULL};
      int err = posix_spawn(NULL, prog, NULL, &attr, args, environ);
      _exit(err ? err : 99);
    }
    st = 0;
    assert(waitpid(p, &st, 0) == p && WIFSIGNALED(st) && WTERMSIG(st) == SIGKILL);
  }

  printf("done\n");
  return 0;
}

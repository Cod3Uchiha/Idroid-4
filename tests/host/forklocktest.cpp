// SPDX-License-Identifier: GPL-3.0-or-later

// fork_guest holds the locks of many parts of the kernel over the host's fork. The watcher thread
// that closes a dropped file port's descriptor takes Wi-Fi's lock under the file ports' lock, so
// fork_guest has to take these two in the same order. The test stops the watcher between its two
// locks until the fork has come to the file ports' lock: with the other order both wait for ever.
//   scripts/test-host.sh
#include <pthread.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <thread>

#include "../../kernel/proc.cpp"

// The parts of fork_guest that this test does not use.
namespace idroid {
bool thread_ending() { return false; }
bool guest_signal_has_pending(ThreadHost*) { return false; }
int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*fn)(void*), void* arg) {
  return pthread_create(t, attr, fn, arg);
}
void probes_before_fork() {}
void probes_after_fork() {}
namespace battery { void before_fork() {} void after_fork(bool) {} }
namespace bluetooth::audio { void closed(int) {} void reset_after_fork() {} }
namespace gpu { void before_fork() {} void after_fork(bool) {} }
namespace iosurface { void before_fork() {} void after_fork(bool) {} void port_gone(uint32_t) {} }
namespace kevent {
void before_fork() {}
void after_fork(bool) {}
void fd_duplicated(int, int) {}
void fd_gone(int) {}
void wake_timers() {}
bool watch_network(int) { return false; }
}
namespace loader { void stop_cache_prefetch() {} }
namespace mig { void before_fork() {} void after_fork(bool) {} }
namespace path { const char* root() { return "/"; } void fork_child() {} }
namespace sandbox { void before_fork() {} void after_fork(bool) {} }
namespace sysv_shm {
void before_fork() {}
void after_fork(bool) {}
bool inherit_locked(int32_t, int32_t) { return false; }  // as when memory is short
void release(int32_t) {}
}
namespace torch { void before_fork() {} void after_fork(bool) {} }
namespace trap {
bool copy_in(void*, uint64_t, size_t) { return false; }
bool copy_out(uint64_t, const void*, size_t) { return false; }
uint32_t net_ipv4_source() { return 0; }
uint32_t received_persona(uint32_t sent) { return sent; }
void codesign_before_fork() {}
void codesign_after_fork(bool) {}
void open_before_fork() {}
void open_after_fork(bool) {}
void reset_fd_slots_after_fork() {}
}
namespace vm {
void before_fork() {}
void after_fork() {}
void share_before_fork() {}
void share_after_fork() {}
}
}  // namespace idroid

using namespace idroid;

static void fail(const char* why) {
  printf("FAILED: %s\n", why);
  fflush(stdout);
  _exit(1);
}

static bool wait_for(const std::atomic<bool>& flag, int seconds) {
  const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
  while (!flag) {
    if (std::chrono::steady_clock::now() > end) return false;
    usleep(1000);
  }
  return true;
}

static std::atomic<bool> closing, forking, forked, closed;

// The watcher closes the descriptor: it holds the file ports' lock and is about to take Wi-Fi's.
extern "C" void __real__ZN6idroid4wifi12on_fd_closedEi(int fd);
extern "C" void __wrap__ZN6idroid4wifi12on_fd_closedEi(int fd) {
  closing = true;
  if (!wait_for(forking, 10)) fail("the fork did not come to the file ports' lock");
  __real__ZN6idroid4wifi12on_fd_closedEi(fd);
  closed = true;
}

// The fork is about to wait for the file ports' lock.
extern "C" void __real__ZN6idroid8fileport11before_forkEv();
extern "C" void __wrap__ZN6idroid8fileport11before_forkEv() {
  forking = true;
  __real__ZN6idroid8fileport11before_forkEv();
}

static void take_both_locks() {
  fileport::is_internal_fd(fileport::kPrivate);
  wifi::is_internal_fd(fileport::kPrivate);
}

static void reap(pid_t child, const char* why) {
  int status;
  if (child < 0 || waitpid(child, &status, 0) != child || status) fail(why);
}

int main() {
  alarm(60);
  log_init();
  shm::init();
  proc::init_first(1);
  ipc::init(1);
  wifi::init();
  fileport::init();

  int pair[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair)) fail("socketpair");
  const uint64_t key = fileport::keep(pair[0]);
  if (!key) fail("no file port");
  // Another process drops the port's last right, so this one's watcher closes the descriptor.
  const pid_t other = ::fork();
  if (!other) {
    fileport::port_gone(key);
    _exit(0);
  }
  reap(other, "the process that drops the port");
  if (!wait_for(closing, 10)) fail("the watcher did not close the descriptor");

  std::thread([] {
    const pid_t child = proc::fork_guest();
    if (!child) {
      alarm(10);
      take_both_locks();
      _exit(0);
    }
    reap(child, "the forked child cannot take the locks");
    forked = true;
  }).detach();
  if (!wait_for(forked, 10)) fail("fork and the closing of a file port wait for each other");
  if (!wait_for(closed, 10)) fail("the descriptor was not closed");
  puts("ok fork while a file port's descriptor is closed");

  if (proc::fork_guest(2) != -1 || errno != ENOMEM) fail("a fork without memory has to fail");
  take_both_locks();
  puts("ok a refused fork gives the locks back");
  puts("done");
  fflush(stdout);
  _exit(0);
}

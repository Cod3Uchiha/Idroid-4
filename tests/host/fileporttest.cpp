// SPDX-License-Identifier: GPL-3.0-or-later

// Exercise the SCM_RIGHTS transport even on hosts where pidfd_getfd works, and pidfd_getfd
// where Yama makes ikernel do without.
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <atomic>
#include <cassert>
#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/fileport.h"
#include "../../kernel/ipc.h"
#include "../../kernel/log.h"
#include "../../kernel/mig.h"
#include "../../kernel/pidfd.h"
#include "../../kernel/shm.h"
#include "../../kernel/vm.h"

namespace idroid {
// signals.cpp's: no thread here is being ended by thread_terminate.
bool thread_ending() { return false; }
bool guest_signal_has_pending(ThreadHost*) { return false; }
extern "C" int idroid_guest_write(void* dst, const void* src, size_t n) {
  memcpy(dst, src, n);
  return 0;
}
static bool no_threads;
int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*fn)(void*), void* arg) {
  if (no_threads) return EAGAIN;
  return pthread_create(t, attr, fn, arg);
}
namespace kevent {
void fd_duplicated(int, int) {}
void fd_gone(int) {}
}
namespace iosurface {
void port_gone(uint32_t) {}
}
namespace memobj {
void port_gone(uint64_t) {}
}
namespace gpu {
void event_port_gone(uint64_t) {}
}
namespace trap {
void necp_duplicated(int, int, bool, bool) {}
void net_fd_closed(int) {}
bool copy_in(void* dst, uint64_t src, size_t n) {
  if (!n) return true;
  if (!vm::range_in_guest(src, n)) return false;
  iovec local{dst, n}, remote{reinterpret_cast<void*>(src), n};
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}
bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (!n) return true;
  if (!vm::range_in_guest(dst, n)) return false;
  iovec local{const_cast<void*>(src), n}, remote{reinterpret_cast<void*>(dst), n};
  return process_vm_writev(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}
}
}  // namespace idroid

using namespace idroid;

// Phones have no Yama. Where it is (CI's Ubuntu), fileport::init is told that it is not: a
// parent may take its children's descriptors all the same.
static bool no_yama;
extern "C" int __real_open(const char* path, int flags, ...);
extern "C" int __wrap_open(const char* path, int flags, ...) {
  va_list args;
  va_start(args, flags);
  const int mode = flags & O_CREAT ? va_arg(args, int) : 0;
  va_end(args);
  if (no_yama && !strcmp(path, "/proc/sys/kernel/yama/ptrace_scope")) {
    errno = ENOENT;
    return -1;
  }
  return __real_open(path, flags, mode);
}

// Where a process that drops the last right to a port kills itself.
enum class Dies { No, BeforePortGone, BeforeDrop, AfterDrop };
static Dies dies;
// --wrap of idroid::fileport::port_gone(uint64_t).
void real_port_gone(uint64_t key) __asm__("__real__ZN6idroid8fileport9port_goneEm");
void wrap_port_gone(uint64_t key) __asm__("__wrap__ZN6idroid8fileport9port_goneEm");
void wrap_port_gone(uint64_t key) {
  if (dies == Dies::BeforePortGone) raise(SIGKILL);
  real_port_gone(key);
}

// Called once: before the next message that may wait is sent, and when one that may not finds the
// socket to the relay full, before its sender hears of it.
static void (*on_send)(), (*on_full)();
extern "C" ssize_t __real_sendmsg(int socket, const msghdr* msg, int flags);
extern "C" ssize_t __wrap_sendmsg(int socket, const msghdr* msg, int flags) {
  if (on_send && !(flags & MSG_DONTWAIT)) {
    auto f = on_send;
    on_send = nullptr;
    f();
  }
  if (dies == Dies::BeforeDrop) raise(SIGKILL);
  const ssize_t n = __real_sendmsg(socket, msg, flags);
  if (dies == Dies::AfterDrop) raise(SIGKILL);
  if (n >= 0 || errno != EAGAIN || !(flags & MSG_DONTWAIT) || !on_full) return n;
  auto f = on_full;
  on_full = nullptr;
  f();
  errno = EAGAIN;
  return n;
}

// What getpid says while it is not zero.
static pid_t other_pid;
extern "C" pid_t __real_getpid();
extern "C" pid_t __wrap_getpid() { return other_pid ? other_pid : __real_getpid(); }

// As fileport_makeport, without the Mach port.
static uint64_t keep(int fd) {
  const uint64_t key = fileport::keep(fd);
  assert(!key || fileport::share(key));
  return key;
}

static pid_t child_process() {
  int task = ipc::task_create_for_spawn(101, ipc::current_task());
  assert(task >= 0);
  fileport::before_fork();
  pid_t child = fork();
  fileport::after_fork(child == 0);
  assert(child >= 0);
  if (!child) ipc::become_task(task);
  return child;
}

static void reap(pid_t child) {
  int status;
  assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
}

// An inherited queue keeps the file alive after the sender exits. Reusing
// that queue must not let a stale key read or discard the next file.
static void sender_exit(int fd) {
  auto* key = shm::make<uint64_t>();
  pid_t child = child_process();
  if (!child) {
    *key = keep(fd);
    _exit(!*key);
  }
  reap(child);
  close(fd);
  fd = fileport::copy(*key);
  assert(fd >= 0 && lseek(fd, 0, SEEK_CUR) == 42);
  fileport::port_gone(*key);
  auto next = keep(fd);
  assert(next && next != *key);
  assert(fileport::copy(*key) < 0 && errno == EBADF);
  fileport::port_gone(*key);
  int copy = fileport::copy(next);
  assert(copy >= 0);
  close(copy);
  close(fd);
  fileport::port_gone(next);
  shm::free(key);
}

// With the relay enabled, both the local owner and the server hold a
// private copy. Their slots must be available to the child as guest fds.
static void reuse_relay_slots() {
  int p[2];
  assert(!pipe(p));
  auto key = keep(p[1]);
  assert(key);
  int limit = fcntl(p[1], F_DUPFD_CLOEXEC, fileport::kPrivate);
  assert(limit >= 0);
  pid_t child = child_process();
  if (!child) {
    int reused = 0;
    for (;;) {
      int fd = fcntl(p[1], F_DUPFD_CLOEXEC, fileport::kPrivate);
      assert(fd >= 0);
      if (fd > limit) break;
      assert(!fileport::is_internal_fd(fd));
      ++reused;
    }
    assert(reused >= 2);
    _exit(0);
  }
  reap(child);
  fileport::port_gone(key);
  close(limit);
  close(p[0]);
  close(p[1]);
}

static void read_only() {
  const char* dir = getenv("TMPDIR");
  if (!dir) dir = access("/tmp", W_OK) ? "/data/local/tmp" : "/tmp";
  char path[1024];
  snprintf(path, sizeof path, "%s/fileport-XXXXXX", dir);
  int tmp = mkstemp(path);
  assert(tmp >= 0);
  close(tmp);
  int fd = open(path, O_RDONLY);
  assert(fd >= 0 && !unlink(path) && lseek(fd, 137, SEEK_SET) == 137);
  // Exercise both the inherited queues and a private overflow queue.
  uint64_t keys[32];
  for (auto& key : keys) {
    key = keep(fd);
    assert(key);
  }
  pid_t child = child_process();
  if (!child) {
    close(fd);
    int a = fileport::copy(keys[0]), b = fileport::copy(keys[31]);
    assert(a >= 0 && b >= 0 && a != b);
    assert((fcntl(a, F_GETFL) & O_ACCMODE) == O_RDONLY);
    assert(lseek(a, 0, SEEK_CUR) == 137 && lseek(a, 42, SEEK_SET) == 42);
    assert(lseek(b, 0, SEEK_CUR) == 42);
    _exit(0);
  }
  reap(child);
  assert(lseek(fd, 0, SEEK_CUR) == 42);
  for (auto key : keys) {
    fileport::port_gone(key);
    assert(fileport::copy(key) < 0 && errno == EBADF);
  }
  sender_exit(fd);
}

// A child can send a socket, exit, and leave a valid port behind. Conversely
// the last send right can go away in a child while the creator keeps running.
static void lifetime(bool child_sends) {
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  auto* key = shm::make<uint64_t>();
  if (!child_sends) {
    *key = keep(pair[0]);
    assert(*key);
  }
  pid_t child = child_process();
  if (child_sends && !child) {
    *key = keep(pair[0]);
    _exit(!*key);
  }
  close(pair[0]);
  if (child_sends) reap(child);
  if (child_sends || !child) {
    int a = fileport::copy(*key), b = fileport::copy(*key);
    assert(a >= 0 && b >= 0 && a != b);
    assert(write(a, "a", 1) == 1 && write(b, "b", 1) == 1);
    close(a);
    close(b);
    fileport::port_gone(*key);
    if (!child) _exit(0);
  }
  if (!child_sends) reap(child);
  char buf[2];
  assert(recv(pair[1], buf, sizeof buf, MSG_WAITALL) == 2 && buf[0] == 'a' && buf[1] == 'b');
  pollfd p{pair[1], POLLIN, 0};
  assert(poll(&p, 1, 3000) == 1 && read(pair[1], buf, 1) == 0);
  assert(fileport::copy(*key) < 0 && errno == EBADF);
  close(pair[1]);
  shm::free(key);
}

// The number a sender's reference has can be another file's by the time a receiver asks: the
// sender closed all its descriptors, or exited and its pid was given again, perhaps to the
// receiver itself.
static void number_reused(bool to_receiver) {
  int pair[2], other[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair) && !pipe(other));
  auto* key = shm::make<uint64_t>(2);
  pid_t child = child_process();
  if (!child) {
    // The receiver's low numbers are in use.
    for (int i = 0; to_receiver && i < 64; ++i) assert(fcntl(pair[0], F_DUPFD, fileport::kPrivate) >= 0);
    if (to_receiver) other_pid = getppid();
    const uint64_t made = keep(pair[0]);
    other_pid = 0;
    assert(made);
    int fd = fileport::kPrivate;
    while (fileport::is_endpoint(fd) || !fileport::is_internal_fd(fd)) ++fd;
    assert(dup2(other[1], fd) == fd);
    key[1] = fd;
    __atomic_store_n(key, made, __ATOMIC_RELEASE);
    pause();
  }
  while (!__atomic_load_n(key, __ATOMIC_ACQUIRE)) usleep(1000);
  const int number = static_cast<int>(key[1]);
  if (to_receiver) assert(fcntl(number, F_GETFD) < 0 && dup2(other[1], number) == number);
  int fd = fileport::copy(*key);
  assert(fd >= 0 && write(fd, "a", 1) == 1);
  char buf[1];
  assert(recv(pair[1], buf, 1, MSG_DONTWAIT) == 1 && buf[0] == 'a');
  fileport::port_gone(*key);
  kill(child, SIGKILL);
  assert(waitpid(child, nullptr, 0) == child);
  if (to_receiver) close(number);
  for (int f : {fd, pair[0], pair[1], other[0], other[1]}) close(f);
  shm::free(key);
}

static void assert_closed(int read_end) {
  char c;
  pollfd p{read_end, POLLIN, 0};
  assert(poll(&p, 1, 3000) == 1 && read(read_end, &c, 1) == 0);
}

// A sender can be killed before its port exists, when nobody could drop the file. Or it exits
// and drops the port while another of its threads shares the file.
static void ends_before_share(bool killed) {
  int p[2];
  assert(!pipe(p));
  pid_t child = child_process();
  if (!child) {
    const uint64_t key = fileport::keep(p[1]);
    assert(key);
    if (killed) raise(SIGKILL);
    other_pid = getppid();  // leaves this process its reference for now
    fileport::port_gone(key);
    other_pid = 0;
    fileport::share(key);
    _exit(0);
  }
  close(p[1]);
  assert(waitpid(child, nullptr, 0) == child);
  assert_closed(p[0]);
  close(p[0]);
}

// The process that drops the last right to a port can be killed before it has told anybody. The
// one that collects it does the rest. The port's maker has exited, or still has its own reference.
static void ends_before_drop(Dies at, bool maker_lives) {
  int p[2];
  assert(!pipe(p));
  auto* key = shm::make<uint64_t>();
  if (maker_lives) *key = keep(p[1]);
  pid_t child = child_process();
  if (!child) {
    if (!maker_lives) *key = keep(p[1]);
    const uint32_t name = ipc::kobject_port(mig::Kobj::kFileport, *key);
    assert(name);
    dies = at;
    ipc::port_deallocate(name);
    _exit(1);
  }
  close(p[1]);
  int status;
  assert(waitpid(child, &status, 0) == child && WIFSIGNALED(status));
  fileport::finish_ended();
  assert_closed(p[0]);
  assert(fileport::copy(*key) < 0 && errno == EBADF);
  close(p[0]);
  shm::free(key);
}

static void ends_before_drop() {
  for (Dies at : {Dies::BeforePortGone, Dies::BeforeDrop, Dies::AfterDrop})
    for (bool maker_lives : {false, true}) ends_before_drop(at, maker_lives);
}

static double now() {
  timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return static_cast<double>(t.tv_sec) + static_cast<double>(t.tv_nsec) / 1e9;
}

// A port can end, and another get its slot, while the first one's file is being sent. The
// other port's file must stay.
static void late_share() {
  static int old[2], pair[2], sending[2], reused[2];
  assert(!pipe(old) && !socketpair(AF_UNIX, SOCK_STREAM, 0, pair) && !pipe(sending) && !pipe(reused));
  auto* key = shm::make<uint64_t>(2);
  pid_t late = child_process();
  if (!late) {
    key[1] = fileport::keep(old[1]);
    assert(key[1]);
    on_send = [] {
      char c;
      assert(write(sending[1], "", 1) == 1 && read(reused[0], &c, 1) == 1);
    };
    fileport::share(key[1]);
    assert(!on_send);
    _exit(0);
  }
  pid_t next = child_process();
  if (!next) {
    char c;
    close(sending[1]);
    assert(read(sending[0], &c, 1) == 1);
    fileport::port_gone(key[1]);
    while (!*key) {
      const uint64_t made = fileport::keep(pair[0]);
      assert(made);
      if (made % 4096 == key[1] % 4096) *key = made;  // the table has 4096 slots
      else fileport::port_gone(made);
    }
    assert(fileport::share(*key));
    assert(write(reused[1], "", 1) == 1);
    _exit(0);
  }
  close(old[1]);
  close(pair[0]);
  close(sending[1]);
  reap(next);
  reap(late);
  int fd = fileport::copy(*key);
  assert(fd >= 0 && write(fd, "a", 1) == 1);
  char c;
  assert(recv(pair[1], &c, 1, MSG_DONTWAIT) == 1 && c == 'a');
  close(fd);
  fileport::port_gone(*key);
  assert_closed(old[0]);
  assert_closed(pair[1]);
  for (int f : {old[0], pair[1], sending[0], reused[0], reused[1]}) close(f);
  shm::free(key);
}

// The last right to a port can go while the socket to the relay is full. The relay may read
// all there is before it is told to look at the table (caught_up).
static void full_relay(bool caught_up) {
  static int p[2], stopped[2], go_on[2];
  static uint64_t* key;
  assert(!pipe(p) && !pipe(stopped) && !pipe(go_on));
  key = shm::make<uint64_t>(3);
  *key = keep(p[1]);
  assert(*key);
  int other = open("/dev/null", O_RDONLY);
  pid_t child = child_process();
  if (!child) {
    key[2] = keep(other);  // only the relay has this one's file soon
    _exit(!key[2]);
  }
  reap(child);
  child = child_process();
  if (!child) {
    char c;
    assert(read(stopped[0], &c, 1) == 1);
    double start;
    do {
      start = now();
      assert(keep(other));
    } while (now() - start < 1);  // the last one waited, in vain
    if (caught_up) on_full = [] {
      assert(write(go_on[1], "", 1) == 1);
      assert(fileport::copy(key[2]) >= 0);  // its answer comes after all before it
    };
    start = now();
    fileport::port_gone(*key);
    key[1] = now() - start < 1;
    assert(!on_full);
    if (!caught_up) assert(write(go_on[1], "", 1) == 1);
    _exit(0);
  }
  close(p[1]);
  fileport::before_fork();  // the relay stands still
  assert(write(stopped[1], "", 1) == 1);
  close(go_on[1]);
  char c;
  assert(read(go_on[0], &c, 1) == 1);
  fileport::after_fork(false);
  reap(child);
  assert_closed(p[0]);
  if (!caught_up) assert(key[1]);  // without waiting for the relay
  fileport::port_gone(key[2]);
  for (int fd : {p[0], stopped[0], stopped[1], go_on[0], other}) close(fd);
  shm::free(key);
}

// A bind can put another socket under a socket's descriptors, the ports' own among them
// (lo_convert in bsd_net.cpp). A receiver gets that one, from a sender that lives or is gone.
static void socket_replaced(bool alive) {
  struct Shared {
    uint64_t keys[2];
    ino_t ino;
    std::atomic<bool> ready;
  };
  auto* s = shm::make<Shared>();
  pid_t child = child_process();
  if (!child) {
    int before = socket(AF_INET, SOCK_DGRAM, 0), after = socket(AF_UNIX, SOCK_DGRAM, 0);
    struct stat old, now, st;
    assert(before >= 0 && after >= 0 && !fstat(before, &old) && !fstat(after, &now));
    for (auto& key : s->keys) {
      key = keep(before);
      assert(key);
    }
    int ports = 0;
    for (int fd = fileport::kPrivate; fd < fileport::kPrivate + 1000; ++fd) {
      if (fstat(fd, &st) || st.st_dev != old.st_dev || st.st_ino != old.st_ino) continue;
      assert(dup3(after, fd, O_CLOEXEC) == fd);
      fileport::replaced(fd);
      ++ports;
    }
    assert(ports == 2);
    s->ino = now.st_ino;
    s->ready = true;
    if (alive) pause();
    _exit(0);
  }
  if (!alive) reap(child);
  while (!s->ready) usleep(1000);
  for (auto key : s->keys) {
    int fd = fileport::copy(key);
    struct stat st;
    assert(fd >= 0 && !fstat(fd, &st));
    assert(st.st_ino == s->ino);
    close(fd);
    fileport::port_gone(key);
  }
  if (alive) {
    kill(child, SIGKILL);
    assert(waitpid(child, nullptr, 0) == child);
  }
  shm::free(s);
}

// Whether this process may take a descriptor from a child. (From itself it always may, also
// where Yama's ptrace_scope is 2 or 3.)
static bool takes_from_child() {
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    pause();
    _exit(0);
  }
  int fd = pidfd::duplicate(child, kLogFd);
  if (fd >= 0) close(fd);
  kill(child, SIGKILL);
  assert(waitpid(child, nullptr, 0) == child);
  return fd >= 0;
}

// Without the relay a parent can still take its child's files, also under Yama's ptrace_scope 1.
static void no_relay() {
  int pair[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
  auto* key = shm::make<uint64_t>();
  pid_t child = child_process();
  if (!child) {
    const uint64_t made = keep(pair[0]);
    assert(made);
    __atomic_store_n(key, made, __ATOMIC_RELEASE);
    pause();
  }
  while (!__atomic_load_n(key, __ATOMIC_ACQUIRE)) usleep(1000);
  int fd = fileport::copy(*key);
  assert(fd >= 0 && write(fd, "a", 1) == 1);
  char c;
  assert(recv(pair[1], &c, 1, MSG_DONTWAIT) == 1 && c == 'a');
  fileport::port_gone(*key);
  kill(child, SIGKILL);
  assert(waitpid(child, nullptr, 0) == child);
  for (int f : {fd, pair[0], pair[1]}) close(f);
  shm::free(key);
}

// A process loses its POSIX locks on a file when it closes *any* descriptor
// for that file, even when the guest still holds its original descriptor.
static void check_lock(int fd) {
  pid_t child = child_process();
  if (!child) {
    struct flock lock{};
    lock.l_type = F_WRLCK;
    assert(!fcntl(fd, F_GETLK, &lock));
    assert(lock.l_type == F_WRLCK && lock.l_pid == getppid());
    _exit(0);
  }
  reap(child);
}

// In the relay host, serving another process's requests opens and closes
// temporary descriptors in the same table as the SETEXEC caller.
static void relay_during_exec(uint64_t key, int first, int end) {
  int ready[2];
  assert(!pipe(ready));
  auto pipe_key = fileport::keep(ready[1]);
  assert(pipe_key);
  pid_t child = child_process();
  if (!child) {
    close(ready[1]);
    for (int i = 0; i < 4096; ++i) {
      int writer = fileport::copy(pipe_key);
      assert(writer >= 0);
      if (!i) assert(write(writer, "x", 1) == 1);
      close(writer);
    }
    _exit(0);
  }
  pollfd started{ready[0], POLLIN, 0};
  char c;
  assert(poll(&started, 1, 5000) == 1 && read(ready[0], &c, 1) == 1);
  // Leave lower slots free for the relay. Keep every installed descriptor
  // open until after the independent observer has checked the lock.
  for (int slot = first; slot < end; ++slot)
    assert(fileport::copy(key, nullptr, slot) == slot);
  reap(child);
  fileport::port_gone(pipe_key);
  close(ready[0]);
  close(ready[1]);
}

static void record_lock(bool relay = false) {
  const char* dir = getenv("TMPDIR");
  if (!dir) dir = access("/tmp", W_OK) ? "/data/local/tmp" : "/tmp";
  char path[1024];
  snprintf(path, sizeof path, "%s/fileport-lock-XXXXXX", dir);
  int fd = mkstemp(path);
  assert(fd >= 0 && !unlink(path));
  struct flock lock{};
  lock.l_type = F_WRLCK;
  assert(!fcntl(fd, F_SETLK, &lock));
  uint64_t keys[32];
  for (auto& key : keys) {
    key = keep(fd);
    assert(key);
  }
  check_lock(fd);
  // Receive into a specific vacant slot with lower gaps, using both the
  // shared queue and the overflow queue. No transient close may drop the lock.
  int spare = open("/dev/null", O_RDONLY);
  assert(spare >= 0);
  int target = fcntl(spare, F_DUPFD_CLOEXEC, 42);
  assert(target > spare);
  int overflow = fcntl(spare, F_DUPFD_CLOEXEC, 42);
  assert(overflow > target);
  close(spare);
  close(target);
  close(overflow);
  assert(fileport::copy(keys[0], nullptr, target) == target);
  assert(fcntl(spare, F_GETFD) < 0 && errno == EBADF);
  check_lock(fd);
  assert(fileport::copy(keys[31], nullptr, overflow) == overflow);
  check_lock(fd);
  constexpr int first = 256, end = 768;
  if (relay) relay_during_exec(keys[0], first, end);
  for (auto key : keys) fileport::port_gone(key);
  check_lock(fd);
  if (relay) {
    for (int slot = first; slot < end; ++slot) close(slot);
  }
  close(target);
  close(overflow);
  close(fd);
}

// Lower limits only in a disposable child. Raising the hard limit depends
// on capabilities, not the uid. Exercise both possible outcomes.
static void limits(rlim_t soft, rlim_t hard) {
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    rlimit initial{soft, hard}, was, now;
    assert(!setrlimit(RLIMIT_NOFILE, &initial));
    assert(fileport::raise_open_files(was, now));
    assert(was.rlim_cur == soft && was.rlim_max == hard);
    assert(now.rlim_max == hard || now.rlim_max == fileport::kOpenFiles);
    assert(now.rlim_cur == (now.rlim_max < fileport::kOpenFiles ? now.rlim_max : fileport::kOpenFiles));
    log_init();
    assert(fcntl(kLogFd, F_GETFD) >= 0);
    ipc::init(100);
    fileport::init();
    if (now.rlim_cur > fileport::kPrivate) {
      assert(fileport::is_endpoint(fileport::kPrivate));
      read_only();
    } else {
      int fd = open("/dev/null", O_RDONLY);
      assert(fd >= 0 && !keep(fd) && errno == EINVAL);
    }
    _exit(0);
  }
  reap(child);
}

int main() {
  rlimit was, now;
  assert(fileport::raise_open_files(was, now));
  if (was.rlim_cur >= fileport::kOpenFiles)
    assert(now.rlim_cur == was.rlim_cur && now.rlim_max == was.rlim_max);
  shm::init();
  limits(1024, 1024);
  if (now.rlim_max >= 4096) limits(512, 4096);
  if (now.rlim_max >= fileport::kOpenFiles) limits(1024, fileport::kOpenFiles);
  log_init();
  // Hosts before Linux 5.6 and Android 12 have no pidfd_getfd.
  const int probe = pidfd::duplicate(getpid(), kLogFd);
  const bool has_pidfd = probe >= 0;
  if (has_pidfd) close(probe);
  else puts("fileporttest: no pidfd_getfd, only the relay is tested");
  pid_t child = fork();
  assert(child >= 0);
  if (!child) {
    ipc::init(100);
    no_yama = true;
    fileport::init();
    read_only();
    record_lock();
    lifetime(false);
    lifetime(true);  // pidfd_getfd has no owner to ask: the first process keeps the file
    number_reused(false);
    number_reused(true);
    ends_before_share(true);
    ends_before_share(false);
    ends_before_drop();
    late_share();
    socket_replaced(true);
    socket_replaced(false);
    if (has_pidfd) {
      full_relay(false);
      full_relay(true);
    }
    _exit(0);
  }
  reap(child);
  if (takes_from_child()) {
    child = fork();
    assert(child >= 0);
    if (!child) {
      ipc::init(100);
      no_threads = true;
      fileport::init(false);
      no_threads = false;
      no_relay();
      socket_replaced(true);
      _exit(0);
    }
    reap(child);
  }
  ipc::init(100);
  fileport::init(false);
  reuse_relay_slots();
  read_only();
  lifetime(false);
  lifetime(true);
  ends_before_share(true);
  ends_before_share(false);
  ends_before_drop();
  late_share();
  socket_replaced(true);
  socket_replaced(false);
  record_lock(true);

  // A long-lived port must survive more creations than the table has slots.
  int fd = open("/dev/null", O_RDONLY);
  auto first = keep(fd);
  assert(first);
  for (int i = 0; i < 4100; ++i) {
    auto key = keep(fd);
    assert(key && key != first);
    fileport::port_gone(key);
  }
  int last = fileport::copy(first);
  assert(last >= 0);
  fileport::port_gone(first);
  close(last);
  close(fd);
  puts("fileporttest: ok");
  fflush(stdout);
  // As in ikernel, terminate the detached IPC and relay threads with the
  // process before C++ teardown can destroy the locks they still use.
  _exit(0);
}

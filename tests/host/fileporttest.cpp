// SPDX-License-Identifier: GPL-3.0-or-later

// Exercise the SCM_RIGHTS transport even on hosts where pidfd_getfd works, and pidfd_getfd
// where Yama makes ikernel do without.
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/time.h>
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
int create_host_thread(pthread_t* t, const pthread_attr_t* attr, void* (*fn)(void*), void* arg) {
  return pthread_create(t, attr, fn, arg);
}
namespace kevent {
void fd_duplicated(int, int) {}
void fd_gone(int) {}
}
namespace iosurface {
void port_gone(uint32_t) {}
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
// parent may take its children's descriptors all the same, and its children its own (PR_SET_PTRACER).
static bool no_yama;
// What getpid says while it is not zero.
static pid_t other_pid;
extern "C" int __real_open(const char* path, int flags, ...);
extern "C" int __wrap_open(const char* path, int flags, ...) {
  va_list args;
  va_start(args, flags);
  const int mode = flags & O_CREAT ? va_arg(args, int) : 0;
  va_end(args);
  // While getpid says another pid, its start time stays this process's.
  if (other_pid && !strncmp(path, "/proc/", 6) && strstr(path, "/stat")) path = "/proc/self/stat";
  if (no_yama && !strcmp(path, "/proc/sys/kernel/yama/ptrace_scope")) {
    errno = ENOENT;
    return -1;
  }
  return __real_open(path, flags, mode);
}

// Runs once, before the next message with a file that a process hands over.
static void (*on_send)();
extern "C" ssize_t __real_sendmsg(int socket, const msghdr* msg, int flags);
extern "C" ssize_t __wrap_sendmsg(int socket, const msghdr* msg, int flags) {
  if (on_send && msg->msg_control && (flags & MSG_DONTWAIT)) {
    auto f = on_send;
    on_send = nullptr;
    f();
  }
  return __real_sendmsg(socket, msg, flags);
}

extern "C" pid_t __real_getpid();
extern "C" pid_t __wrap_getpid() { return other_pid ? other_pid : __real_getpid(); }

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

// As proc::on_exit does.
[[noreturn]] static void leave(int status) {
  fileport::hand_over();
  _exit(status);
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
    *key = fileport::keep(fd);
    _exit(!*key);
  }
  reap(child);
  close(fd);
  fd = fileport::copy(*key);
  assert(fd >= 0 && lseek(fd, 0, SEEK_CUR) == 42);
  fileport::port_gone(*key);
  auto next = fileport::keep(fd);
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
  auto key = fileport::keep(p[1]);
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
    key = fileport::keep(fd);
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
    *key = fileport::keep(pair[0]);
    assert(*key);
  }
  pid_t child = child_process();
  if (child_sends && !child) {
    *key = fileport::keep(pair[0]);
    leave(!*key);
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

static double now() {
  timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return static_cast<double>(t.tv_sec) + static_cast<double>(t.tv_nsec) / 1e9;
}

static void assert_closed(int read_end) {
  char c;
  pollfd p{read_end, POLLIN, 0};
  assert(poll(&p, 1, 3000) == 1 && read(read_end, &c, 1) == 0);
}

// The pid of a sender that is gone can be another process's by the time a receiver asks, with a
// file of its own at the number the port has. Or it is the receiver's own.
static void pid_reused(bool handed, bool to_receiver) {
  int pair[2], other[2];
  assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair) && !pipe(other));
  struct Shared {
    uint64_t key;
    std::atomic<int> number, ready;
  };
  auto* s = shm::make<Shared>();
  pid_t next = to_receiver ? getpid() : child_process();
  if (!next) {
    while (!s->number) usleep(1000);
    assert(dup2(other[1], s->number) == s->number);
    s->ready = 1;
    pause();
  }
  usleep(50000);  // start times count in hundredths of a second
  pid_t child = child_process();
  if (!child) {
    // The numbers from here on are free in the other process.
    for (int i = 0; i < 64; ++i) assert(fcntl(pair[0], F_DUPFD, fileport::kPrivate) >= 0);
    other_pid = next;
    s->key = fileport::keep(pair[0]);
    other_pid = 0;
    assert(s->key);
    int fd = fileport::kPrivate;
    while (fileport::is_endpoint(fd) || !fileport::is_internal_fd(fd)) ++fd;
    s->number = fd;
    if (handed) leave(0);
    _exit(0);
  }
  reap(child);
  const int number = s->number;
  if (to_receiver) assert(fcntl(number, F_GETFD) < 0 && dup2(other[1], number) == number);
  else while (!s->ready) usleep(1000);
  int fd = fileport::copy(s->key);
  if (handed) {
    assert(fd >= 0 && write(fd, "a", 1) == 1);
    char c;
    assert(recv(pair[1], &c, 1, MSG_DONTWAIT) == 1 && c == 'a');
    close(fd);
  } else {
    assert(fd < 0 && errno == ESRCH);
  }
  fileport::port_gone(s->key);
  if (to_receiver) {
    close(number);
  } else {
    kill(next, SIGKILL);
    assert(waitpid(next, nullptr, 0) == next);
  }
  close(pair[0]);
  assert_closed(pair[1]);
  for (int f : {pair[1], other[0], other[1]}) close(f);
  shm::free(s);
}

// A port can end, and another get its slot, while the first one's file is handed over. The other
// port's file must stay.
static void late_hand() {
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
    fileport::hand_over();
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
    fileport::hand_over();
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

// While the relay stands still, neither a process that exits with many ports nor the one that
// drops them waits for long. What did not fit is dropped as well once the relay reads on.
static void relay_stalls() {
  constexpr int kPorts = 3000;
  int p[2];
  assert(!pipe(p));
  struct Shared {
    uint64_t first, keys[kPorts];
    double exit_time, drop_time;
  };
  auto* s = shm::make<Shared>();
  pid_t child = child_process();
  if (!child) {
    s->first = fileport::keep(p[1]);
    leave(!s->first);
  }
  reap(child);
  child = child_process();
  if (!child) {
    for (auto& key : s->keys) assert((key = fileport::keep(p[1])));
    // A signal that arrives during the hand-over does not end it.
    signal(SIGALRM, [](int) {});
    itimerval often{{0, 100000}, {0, 100000}};
    kill(getpid(), SIGSTOP);
    assert(!setitimer(ITIMER_REAL, &often, nullptr));
    const double start = now();
    fileport::hand_over();
    s->exit_time = now() - start;
    _exit(0);
  }
  pid_t drops = child_process();
  if (!drops) {
    close(p[1]);
    kill(getpid(), SIGSTOP);
    const double start = now();
    fileport::port_gone(s->first);
    for (auto key : s->keys) fileport::port_gone(key);
    s->drop_time = now() - start;
    _exit(0);
  }
  close(p[1]);
  for (pid_t stopped : {child, drops}) {
    int status;
    assert(waitpid(stopped, &status, WUNTRACED) == stopped && WIFSTOPPED(status));
  }
  fileport::before_fork();  // the relay stands still
  for (pid_t stopped : {child, drops}) {
    kill(stopped, SIGCONT);
    reap(stopped);
  }
  fileport::after_fork(false);
  assert(s->exit_time > 0.5 && s->exit_time < 4 && s->drop_time < 4);
  assert_closed(p[0]);
  close(p[0]);
  shm::free(s);
}

// The last close of a TCP socket with SO_LINGER and unsent data waits. A fork in the first
// process must not wait for it.
static void lingers() {
  int listener = socket(AF_INET, SOCK_STREAM, 0), peer = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t len = sizeof addr;
  assert(!bind(listener, reinterpret_cast<sockaddr*>(&addr), len) && !listen(listener, 1));
  assert(!getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len));
  assert(!connect(peer, reinterpret_cast<sockaddr*>(&addr), len));
  int sock = accept(listener, nullptr, nullptr);
  assert(sock >= 0);
  auto* key = shm::make<uint64_t>();
  pid_t child = child_process();
  if (!child) {
    linger wait{1, 20};
    assert(!setsockopt(sock, SOL_SOCKET, SO_LINGER, &wait, sizeof wait));
    char data[4096]{};
    while (send(sock, data, sizeof data, MSG_DONTWAIT) > 0) {}
    *key = fileport::keep(sock);
    leave(!*key);
  }
  close(sock);
  reap(child);
  fileport::port_gone(*key);
  usleep(100000);  // the relay closes it
  const double start = now();
  child = child_process();
  if (!child) _exit(0);
  assert(now() - start < 5);
  reap(child);
  close(peer);
  close(listener);
  shm::free(key);
}

// Hosts before Linux 5.6 and Android 12 have no pidfd_getfd, and Yama's ptrace_scope 2 and 3
// allow it only on the process itself.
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
    key = fileport::keep(fd);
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
      assert(fd >= 0 && !fileport::keep(fd) && errno == EINVAL);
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
  if (takes_from_child()) {
    pid_t child = fork();
    assert(child >= 0);
    if (!child) {
      no_yama = true;
      prctl(PR_SET_PTRACER, PR_SET_PTRACER_ANY);  // children may take this process's files too
      ipc::init(100);
      fileport::init();
      read_only();
      record_lock();
      lifetime(false);
      lifetime(true);
      for (bool handed : {false, true})
        for (bool to_receiver : {false, true}) pid_reused(handed, to_receiver);
      late_hand();
      relay_stalls();
      lingers();
      _exit(0);
    }
    reap(child);
  } else {
    puts("fileporttest: no pidfd_getfd, only the relay is tested");
  }
  ipc::init(100);
  fileport::init(false);
  reuse_relay_slots();
  read_only();
  lifetime(false);
  lifetime(true);
  pid_reused(true, true);
  record_lock(true);

  // A long-lived port must survive more creations than the table has slots.
  int fd = open("/dev/null", O_RDONLY);
  auto first = fileport::keep(fd);
  assert(first);
  for (int i = 0; i < 4100; ++i) {
    auto key = fileport::keep(fd);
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

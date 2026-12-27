// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of psynch_mutexwait and psynch_mutexdrop with more mutexes than a table could
// hold: neither may fail for want of a place, and no handoff may be lost, whether it comes
// before its waiter or after, or wakes a thread that is being ended. A process that execs in
// place uses the entries of the old image again.
//   scripts/test-host.sh
#include <setjmp.h>

#include <atomic>
#include <new>
#include <thread>
#include <utility>
#include <vector>

#include "../../kernel/diskimage.h"
#include "../../kernel/signals.h"
#include "../../kernel/threads.h"
#include "syscalls.h"

// The entries made: nothing else in these calls allocates this way.
static std::atomic<int> g_made{0};
void* operator new(size_t n, const std::nothrow_t&) noexcept {
  ++g_made;
  return malloc(n);
}

// An exec has reset the process and looks at the new image (-Wl,--wrap in
// scripts/test-host.sh): there is none, and the test goes on as if it were it.
static jmp_buf g_new_image;
extern "C" bool __wrap__ZN6idroid9diskimage9plan_execEPKcPKS2_RNS0_11ExecRequestE(const char*, const char* const*,
                                                                                  diskimage::ExecRequest&) {
  trap::end_open_exec();
  longjmp(g_new_image, 1);
}

// Waits for n to come to want, a minute at most: with a handoff lost it never does. The
// threads still in the call then end with the process.
static void await(const char* what, const std::atomic<int>& n, int want) {
  for (int i = 0; i < 60000 && n != want; ++i) usleep(1000);
  expect(what, n, want);
  if (n != want) exit(1);
}

// Until the thread, which has only the futex left before it, sleeps there.
static void await_sleep(int tid) {
  char name[64], state = 0;
  snprintf(name, sizeof name, "/proc/self/task/%d/stat", tid);
  for (int i = 0; i < 60000 && state != 'S'; ++i) {
    usleep(1000);
    FILE* f = fopen(name, "r");
    if (!f) break;
    if (fscanf(f, "%*d (%*[^)]) %c", &state) != 1) state = 0;
    fclose(f);
  }
  expect("a waiter's state", state, 'S');
}

// Images that each leave handoffs nobody took and a thread in a wait, and exec the next one.
// The thread waits at a mutex the image before left a handoff for, which is not its own.
static void test_exec(uint64_t base) {
  constexpr int kImages = 6, kMutexes = 3000;
  install_signal_handlers();
  thread_prepare();
  const uint64_t page = guest_pages(16384);
  const uint64_t program = put_text(page, "/program");
  char host[path::kMax];
  expect("the program's path", path::resolve("/program", true, host), 0);
  close(open(host, O_CREAT | O_WRONLY, 0755));
  auto* attr = reinterpret_cast<uint16_t*>(page + 512);
  *attr = 0x40;  // POSIX_SPAWN_SETEXEC
  auto* desc = reinterpret_cast<uint64_t*>(page + 1024);
  desc[0] = 256, desc[1] = page + 512;
  static int image, made[kImages];
  for (image = 0; image < kImages; ++image) {
    const int before = g_made;
    int errors = 0;
    std::atomic<int> tid{0}, out{0};
    std::thread waiter([&] {
      static thread_local ucontext_t uc;
      ThreadHost* self = thread_prepare();
      tid = gettid();
      call(B_psynch_mutexwait, base + 64ull * image);
      ++out;
      stop_if_suspended(self, &uc);  // as a call returns: the exec ends the thread here
    });
    for (int i = 0; i < kMutexes; ++i)
      if (i != image) errors += call(B_psynch_mutexdrop, base + 64ull * i).err != 0;
    while (!tid) usleep(1000);
    await_sleep(tid);
    expect("drops that failed", errors, 0);
    expect("waits an old image's handoff ended", out, 0);
    made[image] = g_made - before;
    if (!setjmp(g_new_image)) {
      const auto r = image % 2 ? call(B_execve, program) : call(B_posix_spawn, 0, program, page + 1024);
      printf("FAIL exec: %d\n", r.err);
      exit(1);
    }
    expect("the old image's thread ended its wait", out, 1);
    waiter.join();
  }
  for (int i = 1; i < kImages; ++i) expect("entries made after an exec", made[i], 0);
}

int main() {
  start("mutexslot");
  const uint64_t base = 0x200000000ull;  // only names: the calls do not read the mutex
  int failed = 0;
  for (int i = 0; i < 20000 && !failed; ++i) {
    const uint64_t m = base + 64ull * i;
    failed = call(B_psynch_mutexdrop, m).err;
    if (!failed) failed = call(B_psynch_mutexwait, m).err;
    if (failed) printf("mutex %d: error %d\n", i, failed);
  }
  expect("a handoff kept for its waiter", failed, 0);
  // Several threads at several mutexes, each handoff taken by one waiter.
  constexpr int kMutexes = 5, kRounds = 20000;
  std::atomic<int> errors{0}, taken{0}, finished{0};
  std::vector<std::thread> threads;
  for (int t = 0; t < 4; ++t) {
    threads.emplace_back([&, t] {
      for (int i = 0; i < kRounds; ++i)
        if (call(B_psynch_mutexwait, base + 64ull * ((i + t) % kMutexes)).err) ++errors;
        else ++taken;
      ++finished;
    });
    threads.emplace_back([&, t] {
      for (int i = 0; i < kRounds; ++i)
        if (call(B_psynch_mutexdrop, base + 64ull * ((i + t) % kMutexes)).err) ++errors;
      ++finished;
    });
  }
  await("threads that finished", finished, 8);
  for (auto& t : threads) t.join();
  expect("errors", errors, 0);
  expect("handoffs", taken, 4 * kRounds);

  // Of two waiters the one the handoff wakes is being ended (thread_terminate): the other has
  // it. Which one that is the futex decides, so it is marked as it comes out of the wait.
  const uint64_t m = base - 64;
  static std::atomic<int> waiting, woken, ended;
  static thread_local ThreadHost* self;
  auto* enter = std::exchange(threads::g_blocking_enter, [](bool* active) {
    *active = true;
    ++waiting;
  });
  auto* leave = std::exchange(threads::g_blocking_leave, [](bool) {
    if (woken++) return;
    ended = gettid();
    __atomic_store_n(&self->terminating, 1, __ATOMIC_RELEASE);
  });
  std::atomic<int> tids[2]{}, answers[2]{-1, -1}, returned{0};
  std::thread waiters[2];
  for (int t = 0; t < 2; ++t)
    waiters[t] = std::thread([&, t] {
      self = thread_prepare();
      threads::t_constrained_worker = true;  // BlockingGuard calls the hooks
      tids[t] = gettid();
      answers[t] = call(B_psynch_mutexwait, m).err;
      thread_retire();
      ++returned;
    });
  await("waiters", waiting, 2);
  for (auto& tid : tids) await_sleep(tid);
  expect("a drop", call(B_psynch_mutexdrop, m).err, 0);
  await("waiters that returned", returned, 2);
  const int first = ended == tids[1];
  expect("the ended thread's wait", answers[first], darwin::EINTR_);
  expect("the other waiter's", answers[!first], 0);
  for (auto& t : waiters) t.join();
  threads::g_blocking_enter = enter;
  threads::g_blocking_leave = leave;

  test_exec(base);
  return finish();
}

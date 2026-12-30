// SPDX-License-Identifier: GPL-3.0-or-later

// Descriptor numbers that a call of this process is using, for a close or dup2 onto them.
#pragma once
#include <sys/types.h>
#include <cerrno>
#include <cstdint>

#include "pthread_cancel.h"
#include "shm.h"

namespace idroid::trap {

// A descriptor number that a call uses over more than one step (sendfile), or waits on. A close
// or dup2 onto it marks the watch.
struct FdWatch {
  int fd;
  bool replaced = false;
  FdWatch* next = nullptr;
  int32_t waiter = 0;  // the thread to interrupt (WaitingCall)
  bool ended = false;  // interrupted for a close or dup2
  bool out = false;    // and out of the host's call, waiting for what becomes of the number
  bool spared = false; // the dup2 it was interrupted for did not replace the number
};
enum class Interrupted { ByOther, Gone, GoOn };
// bsd.cpp (absent in host tests that link bsd_net.cpp alone).
void watch_fd(FdWatch& w) __attribute__((weak));
void unwatch_fd(FdWatch& w) __attribute__((weak));
// After an EINTR. For a close or dup2 it returns once that is done: Gone, or GoOn where the
// dup2 failed and the descriptor is what it was.
Interrupted interrupted(FdWatch& w) __attribute__((weak));

// Around a host call that may wait on a guest's socket. Linux leaves a thread waiting on a
// socket whose descriptor another thread closes; XNU ends the wait. So the close interrupts
// the thread until it is out of the call, and closes then (bsd.cpp EndedCalls).
class WaitingCall {
 public:
  explicit WaitingCall(int fd) : w_{fd} {
    if (fd < 0 || !watch_fd) return;
    w_.waiter = shm::tid();
    watch_fd(w_);
    in_ = true;
  }
  ~WaitingCall() { leave(); }
  // With the call's result and errno: whether to make the call again. If not, the call is no
  // longer watched, and errno is `gone` where a close ended the wait.
  bool again(ssize_t r, int gone = EBADF) {
    int error = errno;
    if (r < 0 && error == EINTR && in_) {
      const Interrupted why = interrupted(w_);
      if (why != Interrupted::ByOther) drain_ = true;
      if (why == Interrupted::GoOn) {
        drain();
        return true;
      }
      if (why == Interrupted::Gone) error = gone;
    }
    leave();
    errno = error;
    return false;
  }
  WaitingCall(const WaitingCall&) = delete;
  WaitingCall& operator=(const WaitingCall&) = delete;

 private:
  void leave() {
    if (!in_) return;
    in_ = false;
    unwatch_fd(w_);
    if (w_.ended || w_.spared) drain_ = true;
    drain();
  }
  // No signal is sent any more; one that came too late is not to interrupt the next call.
  void drain() {
    if (drain_ && pthread_cancel::g_drain_cancel_signal) pthread_cancel::g_drain_cancel_signal();
    drain_ = false;
  }
  FdWatch w_;
  bool in_ = false;
  bool drain_ = false;
};

}  // namespace idroid::trap

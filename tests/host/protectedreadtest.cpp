// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of reads and receives into a buffer that a zero-copy vm_copy left write-protected
// (memobj.h prepare_write). Linux drops a datagram whose copy faults, so a retry after the
// fault finds nothing (or waits for the next one), and ends a file's read at the first
// protected page with a short count. A call that stores nothing leaves the protection.
//   scripts/test-host.sh
#include <sys/uio.h>

#include <thread>
#include <vector>

#include "../../kernel/pthread_cancel.h"
#include "../../kernel/signals.h"
#include "syscalls.h"

// Whether the host lets the page be written, or -1.
static int host_writable(uint64_t at) {
  FILE* maps = fopen("/proc/self/maps", "r");
  if (!maps) return -1;
  char line[1024], prot[5];
  unsigned long long lo, hi;
  int writable = -1;
  while (writable < 0 && fgets(line, sizeof line, maps))
    if (sscanf(line, "%llx-%llx %4s", &lo, &hi, prot) == 3 && at >= lo && at < hi) writable = prot[1] == 'w';
  fclose(maps);
  return writable;
}

struct Message {  // Darwin's struct msghdr_x: its msghdr, and the length received
  uint64_t name;
  uint32_t name_len, pad;
  uint64_t iov;
  int32_t count, pad2;
  uint64_t control;
  uint32_t control_len, flags;
  uint64_t received;
};

int main() {
  constexpr uint64_t kKiB = 1024, kSize = 256 * kKiB, kHeld = 64 * kKiB;
  start("protectedread");
  alarm(30);  // a call that waits for ever
  const uint64_t buf = guest_pages(kSize), copy = guest_pages(kSize), args = guest_pages(16 * kKiB);
  char* scratch = reinterpret_cast<char*>(args);
  char* bytes = reinterpret_cast<char*>(buf);
  auto protect = [&](uint64_t at, uint64_t size) {
    expect("vm_copy", memobj::vm_copy(at, size, copy), 0);
    // It may copy the bytes instead, and then there is nothing to test.
    expect("the source is writable", host_writable(at), 0);
    expect("its last page is writable", host_writable(at + size - 1), 0);
  };
  // Gives the pages back, for the test's own stores.
  auto clear = [&] {
    memobj::prepare_write(buf, kSize);
    memset(bytes, 0, kSize);
  };
  iovec* iov = reinterpret_cast<iovec*>(scratch + 256);
  Message* messages = reinterpret_cast<Message*>(scratch + 512);
  // Each call twice: as a cancellation point, which a guest thread's is unless it is a _nocancel
  // one, it reaches the host another way (pthread_cancel.h).
  pthread_cancel::g_cancel_syscall = idroid_cancel_syscall;
  uint32_t flags = pthread_cancel::kInitialFlags;

  const char* names[] = {"read", "recvfrom", "recvmsg", "readv"};
  auto receive = [&](int how, int fd, uint64_t at, uint64_t size, int options = 0) {
    *iov = {reinterpret_cast<void*>(at), size};
    messages[0] = {0, 0, 0, args + 256, 1, 0, 0, 0, 0, 0};
    return result(how == 0   ? call(B_read, fd, at, size)
                  : how == 1 ? call(B_recvfrom, fd, at, size, options)
                  : how == 2 ? call(B_recvmsg, fd, args + 512, options)
                             : call(B_readv, fd, args + 256, 1));
  };
  auto socket_pair = [&](int type, int* pair) {
    expect("socketpair", result(call(B_socketpair, 1, type, 0, args)), 0);
    memcpy(pair, scratch, 2 * sizeof *pair);
  };
  auto set_nonblocking = [&](int fd, bool on) {
    expect("F_SETFL", result(call(B_fcntl, fd, 4 /*F_SETFL*/, on ? 4 /*O_NONBLOCK*/ : 0)), 0);
  };

  // Sockets that keep a message's ends: a lost one is an error, as the receiver does not wait.
  for (int type : {SOCK_DGRAM, SOCK_SEQPACKET}) {
    int pair[2];
    socket_pair(type, pair);
    set_nonblocking(pair[0], true);
    // With many copies to look through, prepare_datagram asks for the socket's type first.
    if (type == SOCK_SEQPACKET)
      for (int i = 0; i < 150; ++i)
        expect("vm_copy", memobj::vm_copy(guest_pages(kHeld), kHeld, guest_pages(kHeld)), 0);
    for (int i = 0; i < 8; ++i) {
      const int how = i % 4;
      pthread_cancel::CancelPointGuard point(i < 4 ? nullptr : &flags);
      clear();
      protect(buf, 2 * kHeld);
      expect("nothing is queued", receive(how, pair[0], buf, kHeld), -darwin::EAGAIN_);
      expect("the protection after EAGAIN", host_writable(buf), 0);
      expect("send", write(pair[1], "hello", 5), 5);
      expect(names[how], receive(how, pair[0], buf, kHeld), 5);
      expect("its bytes", memcmp(bytes, "hello", 5), 0);
    }
    // A socket that waits, and a call that does not.
    set_nonblocking(pair[0], false);
    for (int how = 0; how < 4; ++how) {
      clear();
      protect(buf, 2 * kHeld);
      if (how == 1 || how == 2) {
        expect("MSG_DONTWAIT", receive(how, pair[0], buf, kHeld, 0x80), -darwin::EAGAIN_);
        expect("the protection after MSG_DONTWAIT", host_writable(buf), 0);
        expect("MSG_OOB", receive(how, pair[0], buf, kHeld, 0x81), -darwin::ENOTSUP_);
        clear();
        protect(buf, 2 * kHeld);
      }
      std::thread sender([&] {
        usleep(100000);
        (void)!write(pair[1], "later", 5);
      });
      expect("a receive that waits", receive(how, pair[0], buf, kHeld), 5);
      expect("the bytes it waited for", memcmp(bytes, "later", 5), 0);
      sender.join();
    }
    // The end, which stores nothing either, is not EAGAIN.
    close(pair[1]);
    set_nonblocking(pair[0], true);
    if (type == SOCK_SEQPACKET) expect("the peer is gone", receive(0, pair[0], buf, kHeld), 0);
    close(pair[0]);
  }
  {  // recvmsg_x: a buffer that gets no datagram stays protected.
    int pair[2];
    socket_pair(SOCK_DGRAM, pair);
    clear();
    protect(buf, kHeld);
    expect("vm_copy", memobj::vm_copy(buf + 2 * kHeld, kHeld, copy + 2 * kHeld), 0);
    expect("the second buffer is writable", host_writable(buf + 2 * kHeld), 0);
    iov[0] = {bytes, 100};
    iov[1] = {bytes + 2 * kHeld, 100};
    messages[0] = {0, 0, 0, args + 256, 1, 0, 0, 0, 0, 0};
    messages[1] = {0, 0, 0, args + 256 + sizeof *iov, 1, 0, 0, 0, 0, 0};
    expect("send", write(pair[1], "hello", 5), 5);
    expect("recvmsg_x", result(call(B_recvmsg_x, pair[0], args + 512, 2)), 1);
    expect("its length", static_cast<long long>(messages[0].received), 5);
    expect("its bytes", memcmp(bytes, "hello", 5), 0);
    expect("the buffer not used", host_writable(buf + 2 * kHeld), 0);
    // A datagram in two parts, of which only the second is protected.
    clear();
    protect(buf + kHeld, kHeld);
    iov[0] = {bytes, 2};
    iov[1] = {bytes + kHeld, 100};
    set_nonblocking(pair[0], true);
    expect("send", write(pair[1], "hello", 5), 5);
    expect("readv in two parts", result(call(B_readv, pair[0], args + 256, 2)), 5);
    expect("the second part", memcmp(bytes + kHeld, "llo", 3), 0);
    close(pair[0]);
    close(pair[1]);
  }

  // A stream socket and a pipe lose nothing, and may answer short: they are not waited on for more.
  for (int i = 0; i < 2; ++i) {
    int pair[2];
    if (i) expect("pipe", pipe(pair), 0);
    else socket_pair(SOCK_STREAM, pair);
    for (int how : {0, 3}) {
      clear();
      protect(buf, kHeld);
      expect("send", write(pair[1], "hello", 5), 5);
      expect("read of a stream", receive(how, pair[0], buf, kHeld), 5);
      clear();
      protect(buf + kHeld, kHeld);
      expect("send", write(pair[1], "hello", 5), 5);
      expect("read up to a protected page", receive(how, pair[0], buf + kHeld - 5, kHeld), 5);
      expect("the page after it", host_writable(buf + kHeld), 0);
    }
    close(pair[0]);
    close(pair[1]);
  }

  // Files: the protection starts in the middle of the buffer.
  std::vector<char> want(kSize + 1);
  for (size_t i = 0; i < want.size(); ++i) want[i] = static_cast<char>(i * 7 + (i >> 8));
  strcpy(scratch, "/file");
  const long long fd = result(call(B_open, args, 0x0602 /*O_RDWR|O_CREAT|O_TRUNC*/, 0644));
  expect("write the file", write(static_cast<int>(fd), want.data(), kSize), kSize);
  const char* file_names[] = {"read a file", "readv a file", "pread a file", "preadv a file"};
  // One of the calls, of size bytes to at from the file's offset. The parts end inside pages.
  auto read_file = [&](int how, uint64_t at, uint64_t size, uint64_t offset) {
    iov[0] = {reinterpret_cast<void*>(at), 100};
    iov[1] = {reinterpret_cast<void*>(at), 0};
    iov[2] = {reinterpret_cast<void*>(at + 100), kHeld};
    iov[3] = {reinterpret_cast<void*>(at + 100 + kHeld), size - 100 - kHeld};
    if (how < 2) expect("lseek", result(call(B_lseek, fd, offset, 0)), static_cast<long long>(offset));
    const long long r = result(how == 0   ? call(B_read, fd, at, size)
                               : how == 1 ? call(B_readv, fd, args + 256, 4)
                               : how == 2 ? call(B_pread, fd, at, size, offset)
                                          : call(B_preadv, fd, args + 256, 4, offset));
    if (how < 2 && r >= 0)
      expect("the file's position", result(call(B_lseek, fd, 0, 1)), static_cast<long long>(offset) + r);
    return r;
  };
  for (int i = 0; i < 8; ++i) {
    const int how = i % 4;
    pthread_cancel::CancelPointGuard point(i < 4 ? nullptr : &flags);
    // Of the file's end, which falls short of the buffer's; not aligned like the buffer.
    for (uint64_t shift : {0, 1, 9}) {
      clear();
      protect(buf + kHeld, kHeld);
      expect(file_names[how], read_file(how, buf + shift, kSize - shift, 5), static_cast<long long>(kSize - std::max<uint64_t>(shift, 5)));
      expect("the file's bytes", memcmp(bytes + shift, want.data() + 5, kSize - std::max<uint64_t>(shift, 5)), 0);
      expect("the page read into", host_writable(buf + kHeld), 1);
    }
    // The first page is protected too.
    clear();
    protect(buf, kHeld);
    expect(file_names[how], read_file(how, buf, kSize, 0), kSize);
    expect("the file's bytes", memcmp(bytes, want.data(), kSize), 0);
    // The file ends at the protected page, before it, and before the read: nothing is stored there.
    for (uint64_t left : {kHeld, kHeld - 3, uint64_t{10}, uint64_t{0}}) {
      clear();
      protect(buf + (left ? kHeld : 0), kHeld);
      expect("the end of the file", read_file(how, buf, kSize, kSize - left), static_cast<long long>(left));
      expect("the protection after the end of the file", host_writable(buf + (left ? kHeld : 0)), 0);
    }
  }
  // So short that arm64's copy meets the page in the middle of a store, some bytes early.
  for (uint64_t before = 1; before < 15; ++before) {
    clear();
    protect(buf + kHeld, kHeld);
    expect("a short read across the page's start", result(call(B_pread, fd, buf + kHeld - before, 15, 0)), 15);
    expect("its bytes", memcmp(bytes + kHeld - before, want.data(), 15), 0);
  }
  return finish();
}

# SPDX-License-Identifier: GPL-3.0-or-later

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

HARNESS = r"""
#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <ifaddrs.h>
#include <linux/rtnetlink.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include "network_route.h"
#include "proc.h"
#include "trap.h"
#include "wifi.h"

namespace {
char g_ifname[] = "wlan0";
sockaddr_in g_addr{};
sockaddr_in g_mask{};
ifaddrs g_if{};

int g_sendto_eintr = 0;
int g_recv_eintr = 0;
int g_sendto_calls = 0;
int g_recv_calls = 0;
int g_sendto_delay_us = 0;
int g_recv_delay_us = 0;
bool g_send_forever_eintr = false;
bool g_recv_forever_eintr = false;
int64_t g_last_snd_us = -1;
int64_t g_last_rcv_us = -1;
bool g_snd_nonincreasing = true;
bool g_rcv_nonincreasing = true;
uint32_t g_reply_gw = 0;
int g_pair[2] = {-1, -1};

int64_t mono_ms() {
  timespec ts{};
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return static_cast<int64_t>(ts.tv_sec) * 1000LL + ts.tv_nsec / 1'000'000LL;
}
}  // namespace

extern "C" int __real_getifaddrs(struct ifaddrs**);
extern "C" int __wrap_getifaddrs(struct ifaddrs** ifap) {
  *ifap = &g_if;
  return 0;
}

extern "C" void __real_freeifaddrs(struct ifaddrs*);
extern "C" void __wrap_freeifaddrs(struct ifaddrs* ifa) {
  if (ifa == &g_if) return;
  __real_freeifaddrs(ifa);
}

extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int domain, int type, int protocol) {
  if (domain == AF_NETLINK) {
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, g_pair) != 0) return -1;
    return g_pair[0];
  }
  return __real_socket(domain, type, protocol);
}

extern "C" int __real_setsockopt(int, int, int, const void*, socklen_t);
extern "C" int __wrap_setsockopt(int fd, int level, int opt, const void* val, socklen_t len) {
  if (fd == g_pair[0] && level == SOL_SOCKET && val && len == sizeof(timeval)) {
    const auto* tv = static_cast<const timeval*>(val);
    const int64_t us = static_cast<int64_t>(tv->tv_sec) * 1'000'000LL + tv->tv_usec;
    if (opt == SO_SNDTIMEO) {
      if (g_last_snd_us >= 0 && us > g_last_snd_us) g_snd_nonincreasing = false;
      g_last_snd_us = us;
    } else if (opt == SO_RCVTIMEO) {
      if (g_last_rcv_us >= 0 && us > g_last_rcv_us) g_rcv_nonincreasing = false;
      g_last_rcv_us = us;
    }
  }
  return __real_setsockopt(fd, level, opt, val, len);
}

extern "C" ssize_t __real_sendto(int, const void*, size_t, int, const struct sockaddr*, socklen_t);
extern "C" ssize_t __wrap_sendto(int fd, const void* buf, size_t len, int flags,
                                 const struct sockaddr* addr, socklen_t addrlen) {
  if (fd != g_pair[0]) return __real_sendto(fd, buf, len, flags, addr, addrlen);
  ++g_sendto_calls;
  if (g_sendto_delay_us > 0) usleep(g_sendto_delay_us);
  if (g_send_forever_eintr || g_sendto_eintr > 0) {
    if (g_sendto_eintr > 0) --g_sendto_eintr;
    errno = EINTR;
    return -1;
  }
  return static_cast<ssize_t>(len);
}

extern "C" ssize_t __real_recv(int, void*, size_t, int);
extern "C" ssize_t __wrap_recv(int fd, void* buf, size_t len, int flags) {
  if (fd != g_pair[0]) return __real_recv(fd, buf, len, flags);
  ++g_recv_calls;
  if (g_recv_delay_us > 0) usleep(g_recv_delay_us);
  if (g_recv_forever_eintr || g_recv_eintr > 0) {
    if (g_recv_eintr > 0) --g_recv_eintr;
    errno = EINTR;
    return -1;
  }
  struct Reply {
    nlmsghdr hdr;
    rtmsg rt;
    struct {
      rtattr attr;
      uint32_t addr;
    } gw;
  } reply{};
  reply.hdr.nlmsg_len = sizeof reply;
  reply.hdr.nlmsg_type = RTM_NEWROUTE;
  reply.rt.rtm_family = AF_INET;
  reply.rt.rtm_type = RTN_UNICAST;
  reply.gw.attr = {sizeof reply.gw, RTA_GATEWAY};
  reply.gw.addr = g_reply_gw;
  if (len < sizeof reply) {
    errno = EMSGSIZE;
    return -1;
  }
  memcpy(buf, &reply, sizeof reply);
  return sizeof reply;
}

namespace idroid::wifi {
CarPlayLink carplay_link() { return {}; }
bool enabled() { return false; }
bool powered() { return false; }
bool associated() { return false; }
bool control_plane() { return false; }
}  // namespace idroid::wifi

namespace idroid::proc {
int32_t self_pid() { return 1; }
Transfers& transfers() {
  static Transfers value{};
  return value;
}
}  // namespace idroid::proc

namespace idroid::path {
const char* root() { return "/"; }
size_t root_len() { return 1; }
}  // namespace idroid::path

namespace idroid::trap {
static NetworkRoute fixture;
NetworkRoute network_route() { return fixture; }
bool copy_in(void* dst, uint64_t src, size_t n) {
  memcpy(dst, reinterpret_cast<const void*>(src), n);
  return true;
}
bool copy_out(uint64_t dst, const void* src, size_t n) {
  memcpy(reinterpret_cast<void*>(dst), src, n);
  return true;
}
uint32_t net_guest_ifindex_to_host(uint32_t) { return 0; }
uint32_t net_host_ifindex_to_guest(uint32_t) { return 0; }
bool net_loopback(const sockaddr_storage&) { return false; }
bool net_multipath(int) { return false; }
bool net_en0_ipv4(uint32_t*, uint32_t*);
Sys net_mib(const int*, unsigned, uint64_t, uint64_t);
}  // namespace idroid::trap

static uint64_t dump_route(uint8_t* bytes, size_t cap) {
  int mib[] = {4, 17, 0, 2, 1 /* NET_RT_DUMP */, 0};
  uint64_t size = cap;
  auto r = idroid::trap::net_mib(mib, 6, reinterpret_cast<uint64_t>(bytes), reinterpret_cast<uint64_t>(&size));
  return r.err ? UINT64_MAX : size;
}

static void reset_state() {
  if (g_pair[1] >= 0) {
    close(g_pair[1]);
    g_pair[1] = -1;
  }
  g_pair[0] = -1;
  g_sendto_eintr = 0;
  g_recv_eintr = 0;
  g_sendto_calls = 0;
  g_recv_calls = 0;
  g_sendto_delay_us = 0;
  g_recv_delay_us = 0;
  g_send_forever_eintr = false;
  g_recv_forever_eintr = false;
  g_last_snd_us = -1;
  g_last_rcv_us = -1;
  g_snd_nonincreasing = true;
  g_rcv_nonincreasing = true;
}

int main() {
  g_addr.sin_family = AF_INET;
  g_addr.sin_addr.s_addr = htonl(0xc0000202u);  // 192.0.2.2
  g_mask.sin_family = AF_INET;
  g_mask.sin_addr.s_addr = htonl(0xffffff00u);
  g_reply_gw = htonl(0xc0000201u);  // 192.0.2.1
  g_if.ifa_next = nullptr;
  g_if.ifa_name = g_ifname;
  g_if.ifa_addr = reinterpret_cast<sockaddr*>(&g_addr);
  g_if.ifa_netmask = reinterpret_cast<sockaddr*>(&g_mask);
  idroid::trap::fixture.addr = g_addr.sin_addr.s_addr;
  idroid::trap::fixture.published = false;

  uint8_t bytes[512] = {};

  // 1. Retries EINTR on both sendto() and recv() and returns the gateway route.
  reset_state();
  g_sendto_eintr = 2;
  g_recv_eintr = 2;
  g_sendto_delay_us = 2000;
  g_recv_delay_us = 2000;
  uint64_t n = dump_route(bytes, sizeof bytes);
  if (n != 140 || bytes[92 + 16 + 1] != 2 /* AF_INET */ ||
      memcmp(bytes + 92 + 16 + 4, &g_reply_gw, 4) != 0 ||
      g_sendto_calls != 3 || g_recv_calls != 3 ||
      !g_snd_nonincreasing || !g_rcv_nonincreasing) {
    fprintf(stderr, "retry case failed: n=%llu fam=%u snd=%d rcv=%d snd_ok=%d rcv_ok=%d\n",
            static_cast<unsigned long long>(n), bytes[92 + 16 + 1],
            g_sendto_calls, g_recv_calls, g_snd_nonincreasing, g_rcv_nonincreasing);
    reset_state();
    return 1;
  }

  // 2. Repeated EINTR on recv() stops at the shared 50 ms budget.
  reset_state();
  g_recv_forever_eintr = true;
  g_recv_delay_us = 12000;
  int64_t t0 = mono_ms();
  n = dump_route(bytes, sizeof bytes);
  int64_t elapsed = mono_ms() - t0;
  if (n != 144 || bytes[92 + 16 + 1] != 18 /* AF_LINK */ ||
      g_recv_calls < 2 || g_recv_calls > 10 || elapsed >= 200) {
    fprintf(stderr, "recv budget failed: n=%llu fam=%u calls=%d elapsed=%lld\n",
            static_cast<unsigned long long>(n), bytes[92 + 16 + 1],
            g_recv_calls, static_cast<long long>(elapsed));
    reset_state();
    return 2;
  }

  // 3. Repeated EINTR on sendto() stops at the shared 50 ms budget without calling recv().
  reset_state();
  g_send_forever_eintr = true;
  g_sendto_delay_us = 12000;
  t0 = mono_ms();
  n = dump_route(bytes, sizeof bytes);
  elapsed = mono_ms() - t0;
  if (n != 144 || bytes[92 + 16 + 1] != 18 /* AF_LINK */ ||
      g_sendto_calls < 2 || g_sendto_calls > 10 || g_recv_calls != 0 || elapsed >= 200) {
    fprintf(stderr, "send budget failed: n=%llu fam=%u snd=%d rcv=%d elapsed=%lld\n",
            static_cast<unsigned long long>(n), bytes[92 + 16 + 1],
            g_sendto_calls, g_recv_calls, static_cast<long long>(elapsed));
    reset_state();
    return 3;
  }

  reset_state();
  puts("bsd_if netlink EINTR deadline: ok");
  return 0;
}
"""


class BsdIfNetlinkTest(unittest.TestCase):
    def test_netlink_eintr_and_deadline(self):
        if not sys.platform.startswith("linux"):
            self.skipTest("requires Linux rtnetlink headers and --wrap linker support")
        cxx = shutil.which("c++") or shutil.which("g++")
        if not cxx:
            self.skipTest("C++ compiler unavailable")
        with tempfile.TemporaryDirectory() as td:
            src = os.path.join(td, "harness.cpp")
            exe = os.path.join(td, "harness")
            with open(src, "w", encoding="utf-8") as f:
                f.write(HARNESS)
            cmd = [
                cxx, "-std=gnu++20", "-O2", "-fno-exceptions", "-fno-rtti",
                "-ffunction-sections", "-fdata-sections", "-Wl,--gc-sections",
                "-I", os.path.join(REPO, "kernel"),
                "-Wl,--wrap=getifaddrs,--wrap=freeifaddrs,--wrap=socket,--wrap=sendto,--wrap=recv,--wrap=setsockopt",
                src,
                os.path.join(REPO, "kernel", "bsd_if.cpp"),
                os.path.join(REPO, "kernel", "device_id.cpp"),
                os.path.join(REPO, "kernel", "darwin.cpp"),
                "-o", exe,
            ]
            subprocess.run(cmd, check=True)
            res = subprocess.run([exe], capture_output=True, text=True, timeout=10)
            self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
            self.assertIn("ok", res.stdout)


if __name__ == "__main__":
    unittest.main()

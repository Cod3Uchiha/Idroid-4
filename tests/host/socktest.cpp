// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of the guest's MSG_OOB through kernel/bsd_net.cpp (built for Android, run on
// the device, or on arm64 Linux): Darwin's MSG_OOB is 0x1, as Linux's is, but the guest's
// send/receive flags are translated one by one and it was not among them, so a recv that
// asked for the urgent byte got ordinary stream data instead. Over a loopback TCP
// connection an urgent byte and a normal one are sent, and the guest's recv(MSG_OOB) must
// return the urgent one, as XNU's does.
//   scripts/test-host.sh
#ifdef __ANDROID__
#include <android/api-level.h>
#endif
#include <arpa/inet.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <mutex>
#include <thread>
#include <cstring>
#include <initializer_list>
#include <string>
#include <vector>

#include "../../kernel/gen/trap_names.inc"
#include "../../kernel/bluetooth_audio.h"
#include "../../kernel/commpage.h"
#include "../../kernel/darwin.h"
#include "../../kernel/identity.h"
#include "../../kernel/path.h"
#include "../../kernel/network_route.h"
#include "../../kernel/proc.h"
#include "../../kernel/shm.h"
#include "../../kernel/threads.h"
#include "../../kernel/tcp_endpoints.h"
#include "../../kernel/trap.h"
#include "../../kernel/vm.h"
#include "../../kernel/wifi.h"

static std::atomic<bool> intercept_aux_mdns_send{false};
static std::atomic<int> aux_mdns_intercepted{0};
static std::atomic<uint32_t> intercept_aux_peer_ip{0};
static std::atomic<int> aux_unicast_intercepted{0};
static std::atomic<uint16_t> last_aux_unicast_src_port{0};
static std::atomic<uint16_t> last_aux_unicast_dst_port{0};
static std::atomic<int> last_aux_unicast_ttl{-1};
static std::atomic<int> last_aux_pktinfo_ifindex{0};
static std::atomic<uint32_t> last_aux_pktinfo_src{0};
static std::atomic<uint32_t> hidden_ifaddr_ip{0};
static std::atomic<int> hook_sendmsg_fd{-1};
static void (*sendmsg_pre_hook)(int) = nullptr;

extern "C" ssize_t __real_sendmsg(int, const struct msghdr*, int);
extern "C" ssize_t __wrap_sendmsg(int fd, const struct msghdr* msg, int flags) {
  if (hook_sendmsg_fd.load(std::memory_order_acquire) == fd && fd >= 0 && sendmsg_pre_hook)
    sendmsg_pre_hook(fd);
  if (intercept_aux_mdns_send.load(std::memory_order_acquire) && msg) {
    sockaddr_storage ss{};
    socklen_t slen = sizeof ss;
    const uint32_t peer_ip = intercept_aux_peer_ip.load(std::memory_order_acquire);
    bool is_mdns_mcast = false;
    bool is_peer_unicast = false;
    uint16_t dst_port = 0;
    if (msg->msg_name && msg->msg_namelen >= sizeof(sockaddr_in)) {
      const auto* sa = reinterpret_cast<const sockaddr*>(msg->msg_name);
      uint32_t v4 = 0;
      uint16_t port = 0;
      if (sa->sa_family == AF_INET) {
        const auto* in = reinterpret_cast<const sockaddr_in*>(msg->msg_name);
        v4 = in->sin_addr.s_addr;
        port = in->sin_port;
      } else if (sa->sa_family == AF_INET6 && msg->msg_namelen >= sizeof(sockaddr_in6)) {
        const auto* in6 = reinterpret_cast<const sockaddr_in6*>(msg->msg_name);
        if (IN6_IS_ADDR_V4MAPPED(&in6->sin6_addr)) {
          memcpy(&v4, in6->sin6_addr.s6_addr + 12, 4);
          port = in6->sin6_port;
        }
      }
      if (v4) {
        is_mdns_mcast = (port == htons(5353) && v4 == htonl(0xe00000fb));
        if (peer_ip != 0 && v4 == peer_ip) {
          is_peer_unicast = true;
          dst_port = port;
        }
      }
    } else if (!msg->msg_name && getpeername(fd, reinterpret_cast<sockaddr*>(&ss), &slen) == 0 &&
               ss.ss_family == AF_INET) {
      const auto* in = reinterpret_cast<const sockaddr_in*>(&ss);
      is_mdns_mcast = (in->sin_port == htons(5353) && in->sin_addr.s_addr == htonl(0xe00000fb));
    }
    if (is_mdns_mcast || is_peer_unicast) {
      int pkt_ifindex = 0;
      uint32_t pkt_src = 0;
      if (msg->msg_control && msg->msg_controllen > 0) {
        msghdr copy = *msg;
        for (auto* c = CMSG_FIRSTHDR(&copy); c; c = CMSG_NXTHDR(&copy, c)) {
          if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_PKTINFO &&
              c->cmsg_len >= CMSG_LEN(sizeof(in_pktinfo))) {
            in_pktinfo pi{};
            memcpy(&pi, CMSG_DATA(c), sizeof pi);
            pkt_ifindex = pi.ipi_ifindex;
            pkt_src = pi.ipi_spec_dst.s_addr;
          }
        }
      }
      last_aux_pktinfo_ifindex.store(pkt_ifindex, std::memory_order_release);
      last_aux_pktinfo_src.store(pkt_src, std::memory_order_release);
      if (is_mdns_mcast) {
        aux_mdns_intercepted.fetch_add(1, std::memory_order_acq_rel);
      } else {
        sockaddr_storage local{};
        socklen_t llen = sizeof local;
        uint16_t sport = 0;
        if (getsockname(fd, reinterpret_cast<sockaddr*>(&local), &llen) == 0) {
          if (local.ss_family == AF_INET)
            sport = reinterpret_cast<const sockaddr_in&>(local).sin_port;
          else if (local.ss_family == AF_INET6)
            sport = reinterpret_cast<const sockaddr_in6&>(local).sin6_port;
        }
        int ttl = -1;
        socklen_t tlen = sizeof ttl;
        (void)getsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, &tlen);
        last_aux_unicast_src_port.store(sport, std::memory_order_release);
        last_aux_unicast_dst_port.store(dst_port, std::memory_order_release);
        last_aux_unicast_ttl.store(ttl, std::memory_order_release);
        aux_unicast_intercepted.fetch_add(1, std::memory_order_acq_rel);
      }
      ssize_t total = 0;
      for (size_t i = 0; i < static_cast<size_t>(msg->msg_iovlen); ++i)
        total += static_cast<ssize_t>(msg->msg_iov[i].iov_len);
      return total;
    }
  }
  return __real_sendmsg(fd, msg, flags);
}

extern "C" int __real_getifaddrs(struct ifaddrs**);
extern "C" int __wrap_getifaddrs(struct ifaddrs** ifap) {
  int r = __real_getifaddrs(ifap);
  const uint32_t hide = hidden_ifaddr_ip.load(std::memory_order_acquire);
  if (r == 0 && ifap && *ifap && hide != 0) {
    for (ifaddrs* it = *ifap; it; it = it->ifa_next) {
      if (it->ifa_addr && it->ifa_addr->sa_family == AF_INET &&
          reinterpret_cast<sockaddr_in*>(it->ifa_addr)->sin_addr.s_addr == hide) {
        it->ifa_flags &= ~IFF_UP;
      }
    }
  }
  return r;
}

static std::string test_root = "/";
static uint32_t route_addr;  // the IPv4 source address, 0 when there is no route
static int route_source = -1;
static bool limited_probe, lazy_epoll;
static int probe_epoll = -1;
static int route_probes = 0;
static uint64_t mock_time = 1000;

namespace idroid {
char g_exe_path[1024] = "/data/local/tmp/idroid/socktest";
uint32_t g_log_mask = 0;
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  abort();
}
namespace path {
const char* root() { return test_root.c_str(); }
const char* shm_dir() { return test_root == "/" ? "/unused" : test_root.c_str(); }
size_t root_len() { return 1; }
int resolve(const char* guest, bool, char* host_out, char* resolved_out, const char*, bool) {
  if (host_out) snprintf(host_out, kMax, "%s", guest);
  if (resolved_out) snprintf(resolved_out, kMax, "%s", guest);
  return 0;
}
}  // namespace path
namespace memobj {
bool prepare_write(uint64_t, uint64_t) { return false; }
}  // namespace memobj
namespace kevent {
bool watch_network(int fd) {
  if (lazy_epoll && probe_epoll < 0) probe_epoll = epoll_create1(EPOLL_CLOEXEC);
  route_source = fd;
  return true;
}
void wake_timers() {}
void socket_waiting(int) {}
void socket_ready(int) {}
void socket_connecting(int) {}
void fd_replaced(int) {}
void prepare_poll_fd(int) {}
}  // namespace kevent
namespace fsevents {
void fd_received(int) {}
}  // namespace fsevents
// bsd_net.cpp asks torch whether a socket fd is a writable /dev/idroid-torch descriptor, to
// refuse SCM_RIGHTS of its opener-scoped write access (kernel/torch.cpp). This test is not of
// torch, and no /dev/idroid-torch is opened here, so neither answer ever matches.
namespace torch {
bool is_inherited_writable(int) { return false; }
bool is_writable_fd(int) { return false; }
}  // namespace torch
namespace wifi {
CarPlayLink active;
int binds;
BindResult bind_result;
bool allow_watch = true;
void (*on_carplay_link_hook)() = nullptr;
void (*on_bind_hook)() = nullptr;
CarPlayLink carplay_link() {
  CarPlayLink snap = active;
  if (on_carplay_link_hook) on_carplay_link_hook();
  return snap;
}
BindResult bind_carplay_socket(int, const CarPlayLink& link) {
  ++binds;
  if (on_bind_hook) on_bind_hook();
  return active == link ? bind_result : BindResult::kNotSent;
}
bool watch_carplay_socket(int, const CarPlayLink& link, int) { return allow_watch && active == link; }
bool enabled_stub = false;
int kev_peer_fd = -1;
bool enabled() { return enabled_stub; }
int open_kev_socket() {
  if (!enabled_stub) return -1;
  int pair[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair) != 0) return -1;
  if (kev_peer_fd >= 0) close(kev_peer_fd);
  kev_peer_fd = pair[1];
  return pair[0];
}
void on_fd_closed(int) {}
}  // namespace wifi
namespace bluetooth::audio {
bool call(const char*, int, const uint64_t*, trap::Sys*) { return false; }
void closed(int) {}
}  // namespace bluetooth::audio
namespace commpage {
uint64_t absolute_time() { return mock_time; }
}  // namespace commpage
namespace identity {
bool ios() { return false; }
}  // namespace identity
namespace proc {
void* shared_slot(const char* name, size_t size) {
  // The first listener binds before fork, as the kernel creates its shared slots before fork.
  static void* slot = mmap(nullptr, sizeof(shm::Lock), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  // NECP clients handed to another process (none here).
  static void* offers = mmap(nullptr, 72 * 1024, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  // Shared AF_UNIX peer identity table.
  static void* unix_peers = mmap(nullptr, 6 * 1024 * 1024, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
  if (!strcmp(name, "necp-offers") && offers != MAP_FAILED && size <= 72 * 1024) return offers;
  if (!strcmp(name, "unix-peers") && unix_peers != MAP_FAILED && size <= 6 * 1024 * 1024) return unix_peers;
  if (slot == MAP_FAILED || strcmp(name, "loopback") || size != sizeof(shm::Lock)) abort();
  return slot;
}
static thread_local bool tl_cred_override = false;
static thread_local Cred tl_cred{};
Cred& cred() {
  static Cred c{};
  return tl_cred_override ? tl_cred : c;
}
static thread_local int32_t tl_guest_pid = 10;
int32_t self_pid() { return tl_guest_pid; }
int32_t guest_pid_of(int32_t host_pid) { return host_pid == getpid() ? self_pid() : -1; }
int32_t host_pid_of(int32_t pid) { return pid == self_pid() ? getpid() : -1; }
static bool peer_identity_override = false;
static PeerLookup peer_identity_lookup = PeerLookup::kLiveGuest;
static PeerIdentity peer_identity_stub{};
static int32_t peer_identity_alt_host_pid = 0;
static int32_t peer_identity_alt_guest_pid = 0;
PeerLookup peer_identity_of_host_pid(int32_t host_pid, PeerIdentity* out) {
  if (!out || host_pid <= 0) return PeerLookup::kNotGuest;
  if (peer_identity_override) {
    if (peer_identity_lookup != PeerLookup::kLiveGuest) return peer_identity_lookup;
    *out = peer_identity_stub;
    return PeerLookup::kLiveGuest;
  }
  if (peer_identity_alt_host_pid > 0 && host_pid == peer_identity_alt_host_pid) {
    out->pid = peer_identity_alt_guest_pid;
    out->cred = cred();
    return PeerLookup::kLiveGuest;
  }
  if (host_pid != getpid()) return PeerLookup::kNotGuest;
  out->pid = self_pid();
  out->cred = cred();
  return PeerLookup::kLiveGuest;
}
uint64_t start_abstime_of(int32_t) { return 500; }
int snapshot_net(NetSnapshot* out, int max_out) {
  if (!out || max_out < 1) return 0;
  NetSnapshot s{};
  s.pid = 42;
  s.uid = 501;
  snprintf(s.comm, sizeof s.comm, "demo");
  s.tcp_rx_bytes = 2048;
  s.tcp_tx_bytes = 512;
  s.tcp_rx_packets = 2;
  s.tcp_tx_packets = 1;
  out[0] = s;
  return 1;
}
}  // namespace proc
}  // namespace idroid

namespace idroid::trap {
struct ReplacedSlotRecord {
  int target;
  dev_t old_dev;
  ino_t old_ino;
  bool cloexec;
};
static std::vector<ReplacedSlotRecord> g_replaced_slots;
int replace_matching_slot(int source, int target, dev_t old_dev, ino_t old_ino) {
  int flags = fcntl(target, F_GETFD);
  struct stat current{};
  if (flags < 0 || fstat(target, &current) != 0 ||
      current.st_dev != old_dev || current.st_ino != old_ino) {
    errno = EBADF;
    return -1;
  }
  if (dup3(source, target, (flags & FD_CLOEXEC) ? O_CLOEXEC : 0) < 0) return -1;
  g_replaced_slots.push_back({target, old_dev, old_ino, (flags & FD_CLOEXEC) != 0});
  return 0;
}
static int pending_receiver = -1;
bool stale_carplay_socket(int fd);
struct UnixPeerDebugStats {
  uint32_t bound = 0;
  uint32_t pending = 0;
  uint32_t conn = 0;
  uint32_t ref_nodes = 0;
  uint32_t owners = 0;
  uint64_t in_flight_rights = 0;
};
UnixPeerDebugStats unix_peer_debug_stats();
int carplay_socket_alias(int closing, dev_t dev, ino_t ino);
bool entitlement(const char*, const char*, char*, size_t) { return false; }
static AuditIdentity audit_identity_stub{100000, -1};
AuditIdentity audit_identity_of_pid(int32_t) { return audit_identity_stub; }
bool is_open_receiver(int fd) { return fd >= 0 && fd == pending_receiver; }
shm::Lock* g_status_lock = nullptr;
bool net_call(int n, const uint64_t* a, Sys* out);
Sys dns4(const uint64_t* a);
Sys resolve4(const uint64_t* a);
bool local_dgram(int fd);
Sys net_dgram_write(int fd, iovec* iov, int count);
bool net_tcp_unconnected(int fd);
bool query_dnsproxyd_stream(int fd, const char* name, size_t name_len, uint8_t* stage,
                            size_t stage_cap, size_t* out_len);
int net_lo_closing(int fd);
void net_lo_closed(int port);
uint32_t dns_scope_id(const char* zone);
uint32_t net_ipv4_source() {
  ++route_probes;
  if (limited_probe) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return 0;
    close(fd);
  }
  return route_addr;
}
bool copy_in(void* dst, uint64_t src, size_t n) {
  if (!n) return true;
  if (!vm::range_in_guest(src, n)) return false;
  iovec local{dst, n};
  iovec remote{reinterpret_cast<void*>(src), n};
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}
bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (!n) return true;
  if (!vm::range_in_guest(dst, n)) return false;
  iovec local{const_cast<void*>(src), n};
  iovec remote{reinterpret_cast<void*>(dst), n};
  return process_vm_writev(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}
Sys set_fd_nosigpipe(int fd, bool on) {
  int flags = fcntl(fd, F_GETFL);
  if (flags < 0) return Sys::fail(darwin::err(errno));
  if (fcntl(fd, F_SETFL, on ? flags | O_NOATIME : flags & ~O_NOATIME) < 0)
    return Sys::fail(darwin::err(errno));
  return Sys::ok();
}
}

using namespace idroid;
using namespace idroid::gen;

// The guest's memory is the host's here, at an address in the guest range.
static uint8_t* gmem;
static uint64_t G(size_t off) { return reinterpret_cast<uint64_t>(gmem + off); }
template <typename T>
static T* P(size_t off) { return reinterpret_cast<T*>(gmem + off); }

constexpr size_t kLen = 256, kAddr = 512, kPeer = 1024, kData = 1536;
static int failures;

static void check(const char* what, bool ok) {
  printf("%s: %s\n", what, ok ? "ok" : "FAILED");
  if (!ok) ++failures;
}

static bool guest_map() {
#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
  const uint64_t hints[] = {vm::kGuestLo, vm::kGuestLo + (1ull << 32), vm::kGuestLo + (1ull << 33)};
  for (uint64_t hint : hints) {
    void* p = mmap(reinterpret_cast<void*>(hint), 1 << 20, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != MAP_FAILED) {
      gmem = static_cast<uint8_t*>(p);
      return true;
    }
  }
  perror("mmap guest memory");
  return false;
}

static trap::Sys call(int n, std::initializer_list<uint64_t> args) {
  uint64_t a[8] = {};
  size_t i = 0;
  for (uint64_t v : args) a[i++] = v;
  trap::Sys r;
  if (!trap::net_call(n, a, &r)) return trap::Sys::fail(-1);
  return r;
}

// Darwin's sockaddr_in: a length byte, a family byte, then the port and address, the
// same as the host's after those two.
static void darwin_in(size_t off, uint16_t port, uint32_t addr) {
  uint8_t* p = gmem + off;
  memset(p, 0, 16);
  p[0] = 16;
  p[1] = 2;
  memcpy(p + 2, &port, 2);
  memcpy(p + 4, &addr, 4);
}

static bool readable(int fd, int ms = 0) {
  pollfd p{fd, POLLIN, 0};
  return poll(&p, 1, ms) == 1 && (p.revents & POLLIN);
}

// Simulate Network.bindSocket with loopback only. No test traffic leaves
// the machine. The real Wi-Fi link rejects loopback addresses (wifitest).
// The answer to SO_ATTACH_FILTER, or 0 for the kernel's own.
static int filter_error;
extern "C" int __real_setsockopt(int, int, int, const void*, socklen_t);
extern "C" int __wrap_setsockopt(int fd, int level, int opt, const void* value, socklen_t len) {
  if (filter_error && level == SOL_SOCKET && opt == SO_ATTACH_FILTER) {
    errno = filter_error;
    return -1;
  }
  return __real_setsockopt(fd, level, opt, value, len);
}

// Newer kernels refuse an app's filter on a TCP socket with EPERM: the port opens without it, and
// accept must turn a stranger away.
static void carplay_unfiltered() {
  auto open = [](int type) { return static_cast<int>(call(B_socket, {2, uint64_t(type), 0}).v0); };
  auto close_socket = [](int fd) {
    trap::net_fd_closed(fd);
    close(fd);
  };
  auto bind_zero = [](int fd) {
    darwin_in(kAddr, 0, 0);
    return call(B_bind, {uint64_t(fd), G(kAddr), 16}).err;
  };
  const uint32_t ip = htonl(INADDR_LOOPBACK);
  wifi::active = {ip, htonl(0xff000000), ip, 9, 1};
  wifi::bind_result = wifi::BindResult::kConfirmed;
  strcpy(g_exe_path, "/usr/libexec/airplayd");
  filter_error = ENOMEM;
  int refused = open(SOCK_STREAM);
  check("another filter error still fails the TCP bind", bind_zero(refused) == darwin::err(ENOMEM));
  close_socket(refused);
  filter_error = EPERM;
  int udp = open(SOCK_DGRAM);
  check("UDP does not bind without its filter", bind_zero(udp) == darwin::err(EPERM));
  close_socket(udp);
  for (bool explicit_bind : {true, false}) {
    int listener = open(SOCK_STREAM);
    check("TCP callback opens without a filter", (!explicit_bind || !bind_zero(listener)) &&
          !call(B_listen, {uint64_t(listener), 2}).err);
    sockaddr_in local{};
    socklen_t len = sizeof local;
    check("unfiltered callback has only the local IPv4",
          !getsockname(listener, reinterpret_cast<sockaddr*>(&local), &len) &&
          local.sin_addr.s_addr == ip && local.sin_port);
    for (bool stranger : {true, false}) {
      sockaddr_in from{};
      from.sin_family = AF_INET;
      from.sin_addr.s_addr = stranger ? htonl(0x7f000002) : ip;
      int peer = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
      bool arrived = !bind(peer, reinterpret_cast<sockaddr*>(&from), sizeof from) &&
                     !connect(peer, reinterpret_cast<sockaddr*>(&local), sizeof local) &&
                     send(peer, "x", 1, MSG_NOSIGNAL) == 1 && readable(listener, 1000);
      check("connection reached the unfiltered callback", arrived);
      if (arrived) {
        auto r = call(B_accept, {uint64_t(listener), 0, 0});
        check(stranger ? "refuse a stranger without a filter" : "accept the display after a stranger",
              stranger ? r.err == darwin::err(ECONNABORTED) : !r.err);
        if (!r.err) close_socket(static_cast<int>(r.v0));
      }
      close(peer);
    }
    close_socket(listener);
  }
  filter_error = 0;
  wifi::active = {};
  strcpy(g_exe_path, "/data/local/tmp/idroid/socktest");
}

static void carplay_callbacks() {
  auto close_socket = [](int fd) {
    trap::net_fd_closed(fd);
    close(fd);
  };
  auto open = [](int type) { return static_cast<int>(call(B_socket, {2, uint64_t(type), 0}).v0); };
  auto bind_zero = [](int fd) {
    darwin_in(kAddr, 0, 0);
    return call(B_bind, {uint64_t(fd), G(kAddr), 16});
  };
  const uint32_t ip = htonl(INADDR_LOOPBACK);
  wifi::active = {ip, htonl(0xff000000), ip, 7, 1};
  int ordinary = open(SOCK_STREAM);
  check("other service cannot bind to the display", !bind_zero(ordinary).err && !wifi::binds);
  close_socket(ordinary);
  strcpy(g_exe_path, "/usr/libexec/airplayd");
  const int unreachable = darwin::err(ENETUNREACH);
  for (bool acknowledged : {false, true}) {
    wifi::bind_result = acknowledged ? wifi::BindResult::kConfirmed : wifi::BindResult::kUnconfirmed;
    wifi::allow_watch = !acknowledged;
    int denied = open(SOCK_STREAM);
    int alias = dup(denied);
    if (alias >= 0) trap::necp_duplicated(denied, alias);
    check("unconfirmed binding or watcher failure refuses the request", bind_zero(denied).err == unreachable);
    int attempts = wifi::binds;
    wifi::allow_watch = true;
    wifi::bind_result = wifi::BindResult::kConfirmed;
    check("no retry on an uncertain socket", bind_zero(denied).err == unreachable && wifi::binds == attempts);
    close_socket(denied);
    ++wifi::active.epoch;
    check("new session cannot inherit failed binding through dup",
          alias >= 0 && call(B_listen, {uint64_t(alias), 1}).err == unreachable);
    if (alias >= 0) close_socket(alias);
  }
  wifi::binds = 0;
  wifi::bind_result = wifi::BindResult::kNotSent;

  int listener = open(SOCK_STREAM);
  check("allow retry only before descriptor transfer", bind_zero(listener).err == unreachable);
  wifi::bind_result = wifi::BindResult::kConfirmed;
  auto r = bind_zero(listener);
  check("scoped ephemeral bind", !r.err && wifi::binds == 2);
  if (!r.err) {
    sockaddr_in local{};
    socklen_t len = sizeof local;
    check("callback bound to one local IPv4", !getsockname(listener, reinterpret_cast<sockaddr*>(&local), &len) &&
          local.sin_addr.s_addr == ip && local.sin_port);
    check("scoped callback listen", !call(B_listen, {uint64_t(listener), 2}).err);
    for (int attempt = 0; attempt < 3; ++attempt) {
      int peer = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
      bool started = !connect(peer, reinterpret_cast<sockaddr*>(&local), len) || errno == EINPROGRESS;
      bool arrived = started && readable(listener, 1000);
      check("callback arrived on loopback", arrived);
      if (arrived) {
        if (attempt == 1) wifi::active.peer = htonl(0x7f000002);
        if (attempt == 2) ++wifi::active.epoch;
        auto accepted = call(B_accept, {uint64_t(listener), 0, 0});
        check(attempt == 0 ? "accept current display" :
              attempt == 1 ? "refuse queued callback from another peer" : "refuse callback from old session",
              attempt ? accepted.err == darwin::err(ECONNABORTED) : !accepted.err);
        wifi::active.peer = ip;
        if (!accepted.err) {
          int live = static_cast<int>(accepted.v0);
          int alias = dup(live);
          if (alias >= 0) trap::necp_duplicated(live, alias);
          struct stat st{};
          check("identify accepted callback", alias >= 0 && !fstat(live, &st));
          close_socket(live);
          check("surviving callback alias retains scope", alias >= 0 && !trap::stale_carplay_socket(alias) &&
                trap::carplay_socket_alias(live, st.st_dev, st.st_ino) == alias);
          ++wifi::active.epoch;
          check("callback alias stops accepting writes on session rollover", trap::stale_carplay_socket(alias) &&
                call(B_sendto, {uint64_t(alias), G(kData), 1, 0, 0, 0}).err == unreachable);
          --wifi::active.epoch;
          if (alias >= 0) close_socket(alias);
          check("last close drops the callback", trap::carplay_socket_alias(live, st.st_dev, st.st_ino) < 0);
        }
      }
      close(peer);
    }
  }
  close_socket(listener);
  int udp = open(SOCK_DGRAM);
  int before_bind = dup(udp);
  if (before_bind >= 0) trap::necp_duplicated(udp, before_bind);
  darwin_in(kAddr, htons(5353), htonl(0x7f000002));
  auto connect_udp = [&] { return call(B_connect, {uint64_t(udp), G(kAddr), 16}); };
  check("same prefix is not a display route", !connect_udp().err && wifi::binds == 2);
  darwin_in(kAddr, htons(50116), ip);
  check("clock socket follows peer", !connect_udp().err && wifi::binds == 3);
  darwin_in(kAddr, htons(50116), htonl(0x7f000002));
  check("bound clock socket cannot reach a different peer", connect_udp().err == darwin::err(ENETUNREACH));
  darwin_in(kAddr, htons(50116), ip);
  wifi::active = {};
  check("expired clock socket stays off the default route", connect_udp().err == darwin::err(ENETUNREACH));
  close_socket(udp);
  struct stat clock_socket{};
  check("clock alias predating bind is revocable", before_bind >= 0 && !fstat(before_bind, &clock_socket) &&
        trap::stale_carplay_socket(before_bind) &&
        trap::carplay_socket_alias(udp, clock_socket.st_dev, clock_socket.st_ino) == before_bind);
  if (before_bind >= 0) close_socket(before_bind);
  // A simulated loopback display has no physical interface for mDNS.
  // An explicit response must fail instead of using an unrelated uplink.
  strcpy(g_exe_path, "/usr/sbin/mDNSResponder");
  wifi::active = {ip, htonl(0xff000000), ip, 8, 3};
  int mdns = open(SOCK_DGRAM);
  darwin_in(kAddr, htons(5353), ip);
  auto reply = call(B_sendto, {uint64_t(mdns), G(kData), 1, 0, G(kAddr), 16});
  check("mDNS requires the matching interface", reply.err == darwin::err(ENETUNREACH) && wifi::binds == 3);
  // If the session disappears or rotates while interface lookup fails (display <= 1),
  // fallback must still reject with ENETUNREACH instead of re-querying wifi::carplay_link().
  darwin_in(kAddr, htons(5353), htonl(0xe00000fb));
  wifi::active = {ip, htonl(0xff000000), ip, 8, 3};
  wifi::on_carplay_link_hook = [] { wifi::active = {}; };
  check("mDNS with missing interface rejects vanished session with ENETUNREACH",
        call(B_sendto, {uint64_t(mdns), G(kData), 1, 0, G(kAddr), 16}).err == unreachable);
  wifi::active = {ip, htonl(0xff000000), ip, 8, 3};
  wifi::on_carplay_link_hook = [] { ++wifi::active.epoch; };
  check("mDNS with missing interface rejects rotated session with ENETUNREACH",
        call(B_sendto, {uint64_t(mdns), G(kData), 1, 0, G(kAddr), 16}).err == unreachable);
  wifi::on_carplay_link_hook = nullptr;
  wifi::active = {ip, htonl(0xff000000), ip, 8, 3};
  darwin_in(kAddr, htons(5353), ip);
  // The same mDNSResponder socket also sends on lo0. Model a different
  // display address with no backing interface, keeping all traffic local.
  wifi::active.local = htonl(0x7f000002);
  auto send_mdns = [&](uint32_t index, uint32_t source) {
    struct Header {
      uint64_t name;
      uint32_t name_len, pad0;
      iovec* iov;
      int32_t count, pad1;
      uint64_t control;
      uint32_t control_len, flags;
    };
    const uint32_t pkt[] = {24, IPPROTO_IP, 26 /* Darwin IP_PKTINFO */, index, source, 0};
    memcpy(gmem + kData + 16, pkt, sizeof pkt);
    *P<iovec>(kPeer) = {gmem + kData, 1};
    *P<Header>(kLen) = {G(kAddr), 16, 0, P<iovec>(kPeer), 1, 0, G(kData + 16), sizeof pkt, 0};
    return call(B_sendmsg, {uint64_t(mdns), G(kLen), 0});
  };
  check("mDNS keeps an explicit source address", !send_mdns(0, ip).err);
  check("mDNS keeps an explicit loopback interface", !send_mdns(1, 0).err);
  check("mDNS with empty packet info still needs the display", send_mdns(0, 0).err == unreachable);
  check("mDNS with display source still needs its interface", send_mdns(0, wifi::active.local).err == unreachable);
  int ttl = 0;
  darwin_in(kAddr, htons(5353), htonl(0xe00000fb));
  check("multicast mDNS keeps lo0 during a display session",
        !setsockopt(mdns, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl) && !send_mdns(1, ip).err);
  close_socket(mdns);

  // Audio media daemons (mediaserverd, audiomxd) share single-peer CarPlay routing and callbacks.
  wifi::active = {ip, htonl(0xff000000), ip, 9, 4};
  wifi::bind_result = wifi::BindResult::kConfirmed;
  for (const char* daemon : {"/usr/sbin/mediaserverd", "/usr/libexec/audiomxd"}) {
    strcpy(g_exe_path, daemon);
    int b0 = wifi::binds;
    int au = open(SOCK_DGRAM);
    darwin_in(kAddr, htons(6000), htonl(0x7f000002));
    check("audio daemon keeps non-peer off CarPlay route",
          !call(B_connect, {uint64_t(au), G(kAddr), 16}).err && wifi::binds == b0);
    darwin_in(kAddr, htons(6000), ip);
    check("audio daemon scopes negotiated peer onto CarPlay route",
          !call(B_connect, {uint64_t(au), G(kAddr), 16}).err && wifi::binds == b0 + 1);
    darwin_in(kAddr, htons(6000), htonl(0x7f000002));
    check("scoped audio daemon socket refuses unrelated peer",
          call(B_connect, {uint64_t(au), G(kAddr), 16}).err == unreachable);
    close_socket(au);

    int cb = open(SOCK_STREAM);
    darwin_in(kAddr, 0, ip);
    check("audio daemon explicit local bind scopes callback",
          !call(B_bind, {uint64_t(cb), G(kAddr), 16}).err && wifi::binds == b0 + 2);
    check("audio daemon callback listen", !call(B_listen, {uint64_t(cb), 1}).err);
    sockaddr_in local{};
    socklen_t llen = sizeof local;
    bool have_local = !getsockname(cb, reinterpret_cast<sockaddr*>(&local), &llen);
    check("audio daemon callback getsockname", have_local);
    if (have_local) {
      int p_ok = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
      bool started_ok = p_ok >= 0 && (!connect(p_ok, reinterpret_cast<sockaddr*>(&local), llen) || errno == EINPROGRESS);
      bool ready_ok = started_ok && readable(cb, 1000);
      check("audio daemon accepts negotiated callback", ready_ok);
      if (ready_ok) {
        auto accepted = call(B_accept, {uint64_t(cb), 0, 0});
        check("audio daemon accept succeeds for negotiated peer", !accepted.err);
        if (!accepted.err) close_socket(static_cast<int>(accepted.v0));
      }
      if (p_ok >= 0) close(p_ok);

      int p_bad = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
      bool started_bad = p_bad >= 0 && (!connect(p_bad, reinterpret_cast<sockaddr*>(&local), llen) || errno == EINPROGRESS);
      bool ready_bad = started_bad && readable(cb, 1000);
      check("audio daemon unrelated callback arrives", ready_bad);
      if (ready_bad) {
        wifi::active.peer = htonl(0x7f000002);
        check("audio daemon refuses callback from unrelated peer",
              call(B_accept, {uint64_t(cb), 0, 0}).err == darwin::err(ECONNABORTED));
        wifi::active.peer = ip;
      }
      if (p_bad >= 0) close(p_bad);
    }
    close_socket(cb);
  }

  // Auxiliary CarPlay mDNS sender: refuse ephemeral-port fallback when UDP 5353 is busy,
  // bind UDP 5353 when free (works under both low and high RLIMIT_NOFILE), and explicitly
  // close the cached fd on both guest Exec and Spawn->Exec.
  uint32_t real_ip = 0, real_mask = htonl(0xffffff00), real_ifindex = 0;
  ifaddrs* ifs = nullptr;
  if (getifaddrs(&ifs) == 0 && ifs) {
    for (ifaddrs* it = ifs; it; it = it->ifa_next) {
      if (!it->ifa_name || !it->ifa_addr || !(it->ifa_flags & IFF_UP) ||
          (it->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT)))
        continue;
      if (it->ifa_addr->sa_family == AF_INET) {
        uint32_t idx = if_nametoindex(it->ifa_name);
        if (idx <= 1) continue;
        real_ip = reinterpret_cast<sockaddr_in*>(it->ifa_addr)->sin_addr.s_addr;
        real_ifindex = idx;
        if (it->ifa_netmask && it->ifa_netmask->sa_family == AF_INET)
          real_mask = reinterpret_cast<sockaddr_in*>(it->ifa_netmask)->sin_addr.s_addr;
        break;
      }
    }
    freeifaddrs(ifs);
  }
  if (real_ip != 0 && real_ifindex > 1) {
    intercept_aux_mdns_send.store(true, std::memory_order_release);
    aux_mdns_intercepted.store(0, std::memory_order_release);
    rlimit rl{};
    int scan_cap = (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 2100)
                       ? static_cast<int>(rl.rlim_cur)
                       : 2100;
    auto snapshot_fds = [&] {
      std::vector<int> open_fds;
      for (int fd = 0; fd < scan_cap; ++fd) {
        if (fcntl(fd, F_GETFD) >= 0) open_fds.push_back(fd);
      }
      return open_fds;
    };
    auto find_new_fd = [&](const std::vector<int>& baseline) -> int {
      for (int fd = 0; fd < scan_cap; ++fd) {
        if (fcntl(fd, F_GETFD) >= 0 &&
            std::find(baseline.begin(), baseline.end(), fd) == baseline.end())
          return fd;
      }
      return -1;
    };
    strcpy(g_exe_path, "/usr/sbin/mDNSResponder");
    wifi::active = {real_ip, real_mask, htonl(ntohl(real_ip) ^ 1u), 10, 5};
    wifi::bind_result = wifi::BindResult::kConfirmed;
    int m = open(SOCK_DGRAM);
    darwin_in(kAddr, htons(5353), htonl(0xe00000fb));

    // Verify responder-socket fallback preserves the selected CarPlayLink and matched
    // interface even when UDP 5353 is busy on the host: a vanished/rotated session or
    // an interface that loses its CarPlay address during auxiliary setup must fail
    // with ENETUNREACH instead of falling back onto Android's default route or
    // treating the previously matched interface as unrelated.
    {
      wifi::active = {real_ip, real_mask, htonl(ntohl(real_ip) ^ 1u), 10, 6};
      wifi::bind_result = wifi::BindResult::kConfirmed;
      wifi::on_bind_hook = [] { wifi::active = {}; };
      auto gone_during_fallback = call(B_sendto, {uint64_t(m), G(kData), 1, 0, G(kAddr), 16});
      wifi::on_bind_hook = nullptr;
      check("mDNS fallback rejects vanished CarPlay session with ENETUNREACH",
            gone_during_fallback.err == unreachable);

      wifi::active = {real_ip, real_mask, htonl(ntohl(real_ip) ^ 1u), 10, 7};
      wifi::on_bind_hook = [] { ++wifi::active.epoch; };
      auto rotated_during_fallback = call(B_sendto, {uint64_t(m), G(kData), 1, 0, G(kAddr), 16});
      wifi::on_bind_hook = nullptr;
      check("mDNS fallback rejects rotated CarPlay session with ENETUNREACH",
            rotated_during_fallback.err == unreachable);

      struct Header {
        uint64_t name;
        uint32_t name_len, pad0;
        iovec* iov;
        int32_t count, pad1;
        uint64_t control;
        uint32_t control_len, flags;
      };
      auto send_m_pktinfo = [&](uint32_t guest_if, uint32_t src) {
        const uint32_t pkt[] = {24, IPPROTO_IP, 26 /* Darwin IP_PKTINFO */, guest_if, src, 0};
        memcpy(gmem + kData + 16, pkt, sizeof pkt);
        *P<iovec>(kPeer) = {gmem + kData, 1};
        *P<Header>(kLen) = {G(kAddr), 16, 0, P<iovec>(kPeer), 1, 0, G(kData + 16), sizeof pkt, 0};
        return call(B_sendmsg, {uint64_t(m), G(kLen), 0});
      };
      const uint32_t real_guest_if = trap::net_host_ifindex_to_guest(real_ifindex);
      wifi::active = {real_ip, real_mask, htonl(ntohl(real_ip) ^ 1u), 10, 9};
      wifi::bind_result = wifi::BindResult::kNotSent;
      static uint32_t hide_target = 0;
      hide_target = real_ip;
      wifi::on_bind_hook = [] { hidden_ifaddr_ip.store(hide_target, std::memory_order_release); };
      const int sent_before = aux_mdns_intercepted.load(std::memory_order_acquire);
      auto lost_addr = send_m_pktinfo(real_guest_if, 0);
      wifi::on_bind_hook = nullptr;
      hidden_ifaddr_ip.store(0, std::memory_order_release);
      wifi::bind_result = wifi::BindResult::kConfirmed;
      check("sendmsg with matched CarPlay IP_PKTINFO rejects fallback when interface loses address",
            lost_addr.err == unreachable &&
            aux_mdns_intercepted.load(std::memory_order_acquire) == sent_before);
    }

    // Hold UDP 5353 exclusively (without SO_REUSEPORT) so bind(5353) must fail.
    wifi::active = {real_ip, real_mask, htonl(ntohl(real_ip) ^ 1u), 10, 5};
    int blocker = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    sockaddr_in baddr{};
    baddr.sin_family = AF_INET;
    baddr.sin_addr.s_addr = real_ip;
    baddr.sin_port = htons(5353);
    if (blocker >= 0 && bind(blocker, reinterpret_cast<sockaddr*>(&baddr), sizeof baddr) == 0) {
      auto base_blocked = snapshot_fds();
      (void)call(B_sendto, {uint64_t(m), G(kData), 1, 0, G(kAddr), 16});
      check("mDNS auxiliary sender does not cache ephemeral-port socket when 5353 is busy",
            find_new_fd(base_blocked) < 0);
    }
    if (blocker >= 0) {
      close(blocker);
      blocker = -1;
    }

    // Probe whether UDP 5353 can be bound on the CarPlay address with SO_REUSEADDR/SO_REUSEPORT
    // (succeeds even alongside a host mDNS daemon bound to 0.0.0.0:5353).
    int probe5353 = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    int probe_one = 1;
    if (probe5353 >= 0) {
      (void)setsockopt(probe5353, SOL_SOCKET, SO_REUSEADDR, &probe_one, sizeof probe_one);
      (void)setsockopt(probe5353, SOL_SOCKET, SO_REUSEPORT, &probe_one, sizeof probe_one);
    }
    bool can_bind_5353 = (probe5353 >= 0 &&
                          bind(probe5353, reinterpret_cast<sockaddr*>(&baddr), sizeof baddr) == 0);
    if (probe5353 >= 0) close(probe5353);
    if (can_bind_5353) {
      // Send again and confirm the auxiliary socket binds UDP 5353
      // and is explicitly closed by NecpReset::Exec.
      auto base_free = snapshot_fds();
      (void)call(B_sendto, {uint64_t(m), G(kData), 1, 0, G(kAddr), 16});
      int aux_fd = find_new_fd(base_free);
      sockaddr_in bound{};
      socklen_t blen = sizeof bound;
      check("mDNS auxiliary sender binds UDP 5353 on CarPlay address",
            aux_fd >= 0 && !getsockname(aux_fd, reinterpret_cast<sockaddr*>(&bound), &blen) &&
            bound.sin_port == htons(5353) && bound.sin_addr.s_addr == real_ip);
      trap::necp_reset(trap::NecpReset::Exec);
      check("guest Exec explicitly closes cached mDNS auxiliary fd",
            aux_fd >= 0 && fcntl(aux_fd, F_GETFD) < 0 && errno == EBADF);

      // Verify NecpReset::Spawn immediately closes an inherited auxiliary fd BEFORE Exec,
      // including when another parent thread holds an in-flight shared_ptr reference across fork.
      wifi::active = {real_ip, real_mask, htonl(ntohl(real_ip) ^ 1u), 10, 8};
      auto base_spawn = snapshot_fds();
      (void)call(B_sendto, {uint64_t(m), G(kData), 1, 0, G(kAddr), 16});
      int spawn_aux = find_new_fd(base_spawn);
      check("mDNS auxiliary sender recreated before Spawn test", spawn_aux >= 0);

      static int ready_pipe[2] = {-1, -1};
      static int go_pipe[2] = {-1, -1};
      static std::atomic<int> hook_calls{0};
      static thread_local bool is_sender_thread = false;
      bool pipes_ok = (pipe(ready_pipe) == 0 && pipe(go_pipe) == 0);
      check("Spawn in-flight reference pipes created", pipes_ok);
      if (pipes_ok && spawn_aux >= 0) {
        hook_calls.store(0, std::memory_order_release);
        wifi::on_carplay_link_hook = [] {
          if (!is_sender_thread) return;
          if (hook_calls.fetch_add(1, std::memory_order_acq_rel) == 1) {
            // Second carplay_link() call in try_send_carplay_mdns runs while the sender
            // thread holds a local shared_ptr<OwnedCarPlayMdnsFd> and no mutexes.
            char sig = 'R';
            (void)write(ready_pipe[1], &sig, 1);
            char go = 0;
            (void)read(go_pipe[0], &go, 1);
          }
        };
        std::thread sender([&] {
          is_sender_thread = true;
          (void)call(B_sendto, {uint64_t(m), G(kData), 1, 0, G(kAddr), 16});
          is_sender_thread = false;
        });
        char sig = 0;
        bool paused = readable(ready_pipe[0], 3000) && read(ready_pipe[0], &sig, 1) == 1 && sig == 'R';
        check("sender paused with live shared_ptr across fork", paused);
        trap::necp_before_fork();
        pid_t child = fork();
        trap::necp_after_fork(child >= 0, child == 0);
        if (child == 0) {
          bool open_before = fcntl(spawn_aux, F_GETFD) >= 0;
          trap::necp_reset(trap::NecpReset::Spawn);
          bool closed_after_spawn = fcntl(spawn_aux, F_GETFD) < 0 && errno == EBADF;
          _exit((open_before && closed_after_spawn) ? 0 : 1);
        }
        int status = 0;
        check("NecpReset::Spawn immediately closes inherited mDNS auxiliary fd before Exec",
              child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
        char go = 'G';
        (void)write(go_pipe[1], &go, 1);
        sender.join();
        wifi::on_carplay_link_hook = nullptr;
        close(ready_pipe[0]);
        close(ready_pipe[1]);
        close(go_pipe[0]);
        close(go_pipe[1]);
      }
      check("mDNS auxiliary sends intercepted locally without host multicast egress",
            aux_mdns_intercepted.load(std::memory_order_acquire) >= 3);
      trap::necp_reset(trap::NecpReset::Exec);

      // Verify NecpReset::Spawn also closes an in-flight auxiliary socket paused during
      // setup (inside bind_carplay_socket) BEFORE it is published to g_carplay_mdns.
      {
        wifi::active = {real_ip, real_mask, htonl(ntohl(real_ip) ^ 1u), 10, 11};
        wifi::bind_result = wifi::BindResult::kConfirmed;
        static int setup_ready[2] = {-1, -1};
        static int setup_go[2] = {-1, -1};
        bool sp_ok = (pipe(setup_ready) == 0 && pipe(setup_go) == 0);
        check("Spawn pre-publish setup pipes created", sp_ok);
        if (sp_ok) {
          auto base_setup = snapshot_fds();
          wifi::on_bind_hook = [] {
            char sig = 'B';
            (void)write(setup_ready[1], &sig, 1);
            char go = 0;
            (void)read(setup_go[0], &go, 1);
          };
          std::thread setup_sender([&] {
            (void)call(B_sendto, {uint64_t(m), G(kData), 1, 0, G(kAddr), 16});
          });
          char sig = 0;
          bool paused = readable(setup_ready[0], 3000) &&
                        read(setup_ready[0], &sig, 1) == 1 && sig == 'B';
          check("sender paused during pre-publish auxiliary socket setup", paused);
          int in_flight_fd = find_new_fd(base_setup);
          check("located unpublished in-flight auxiliary fd", in_flight_fd >= 0);
          trap::necp_before_fork();
          pid_t child = fork();
          trap::necp_after_fork(child >= 0, child == 0);
          if (child == 0) {
            bool open_before = in_flight_fd >= 0 && fcntl(in_flight_fd, F_GETFD) >= 0;
            trap::necp_reset(trap::NecpReset::Spawn);
            bool closed_after = in_flight_fd >= 0 && fcntl(in_flight_fd, F_GETFD) < 0 && errno == EBADF;
            _exit((open_before && closed_after) ? 0 : 1);
          }
          int status = 0;
          check("NecpReset::Spawn closes unpublished in-flight auxiliary socket",
                child > 0 && waitpid(child, &status, 0) == child &&
                WIFEXITED(status) && WEXITSTATUS(status) == 0);
          char go = 'G';
          (void)write(setup_go[1], &go, 1);
          setup_sender.join();
          wifi::on_bind_hook = nullptr;
          close(setup_ready[0]);
          close(setup_ready[1]);
          close(setup_go[0]);
          close(setup_go[1]);
          trap::necp_reset(trap::NecpReset::Exec);
        }
      }

      // Unicast classification & TTL:
      // 1) An ordinary DNS query from an ephemeral UDP port to peer:53 must NOT be
      //    redirected to the CarPlay UDP 5353 auxiliary sender or bound on CarPlay.
      // 2) A unicast mDNS reply to peer:5353 uses the UDP 5353 auxiliary sender with TTL 255.
      // 3) A legacy unicast mDNS reply from a socket bound to UDP 5353 to peer:54321 uses the
      //    UDP 5353 auxiliary sender and preserves explicit Darwin IP_TTL control data.
      {
        const uint32_t peer_ip = htonl(ntohl(real_ip) ^ 1u);
        wifi::active = {real_ip, real_mask, peer_ip, 10, 12};
        wifi::bind_result = wifi::BindResult::kConfirmed;
        intercept_aux_peer_ip.store(peer_ip, std::memory_order_release);

        int dns_q = open(SOCK_DGRAM);
        darwin_in(kAddr, htons(53), peer_ip);
        struct Header {
          uint64_t name;
          uint32_t name_len, pad0;
          iovec* iov;
          int32_t count, pad1;
          uint64_t control;
          uint32_t control_len, flags;
        };
        auto send_via = [&](int sock, uint16_t dport_be, int explicit_ttl) {
          darwin_in(kAddr, dport_be, peer_ip);
          *P<iovec>(kPeer) = {gmem + kData, 1};
          if (explicit_ttl > 0) {
            const uint32_t cmsg[] = {16, IPPROTO_IP, 4 /* Darwin IP_TTL */,
                                     static_cast<uint32_t>(explicit_ttl)};
            memcpy(gmem + kData + 16, cmsg, sizeof cmsg);
            *P<Header>(kLen) = {G(kAddr), 16, 0, P<iovec>(kPeer), 1, 0, G(kData + 16), sizeof cmsg, 0};
          } else {
            *P<Header>(kLen) = {G(kAddr), 16, 0, P<iovec>(kPeer), 1, 0, 0, 0, 0};
          }
          return call(B_sendmsg, {uint64_t(sock), G(kLen), 0});
        };

        const int binds_before_dns = wifi::binds;
        const int ucast_before_dns = aux_unicast_intercepted.load(std::memory_order_acquire);
        auto r_dns = send_via(dns_q, htons(53), 0);
        check("ordinary DNS query to overlapping peer:53 bypasses CarPlay mDNS auxiliary sender",
              !r_dns.err && wifi::binds == binds_before_dns &&
              aux_unicast_intercepted.load(std::memory_order_acquire) == ucast_before_dns + 1 &&
              last_aux_unicast_src_port.load(std::memory_order_acquire) != htons(5353) &&
              last_aux_unicast_dst_port.load(std::memory_order_acquire) == htons(53));

        const int binds_before_qu = wifi::binds;
        auto r_qu = send_via(dns_q, htons(5353), 0);
        check("unicast mDNS to peer:5353 uses UDP 5353 auxiliary sender with RFC 6762 TTL 255",
              !r_qu.err && wifi::binds == binds_before_qu + 1 &&
              last_aux_unicast_src_port.load(std::memory_order_acquire) == htons(5353) &&
              last_aux_unicast_dst_port.load(std::memory_order_acquire) == htons(5353) &&
              last_aux_unicast_ttl.load(std::memory_order_acquire) == 255);
        close_socket(dns_q);

        int m5353 = open(SOCK_DGRAM);
        int one = 1;
        (void)setsockopt(m5353, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        (void)setsockopt(m5353, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
        sockaddr_in bind5353{};
        bind5353.sin_family = AF_INET;
        bind5353.sin_addr.s_addr = real_ip;
        bind5353.sin_port = htons(5353);
        if (bind(m5353, reinterpret_cast<sockaddr*>(&bind5353), sizeof bind5353) == 0) {
          const int binds_before_legacy = wifi::binds;
          auto r_legacy = send_via(m5353, htons(54321), 128);
          check("legacy unicast mDNS reply from UDP 5353 uses auxiliary sender and preserves IP_TTL",
                !r_legacy.err && wifi::binds == binds_before_legacy + 1 &&
                last_aux_unicast_src_port.load(std::memory_order_acquire) == htons(5353) &&
                last_aux_unicast_dst_port.load(std::memory_order_acquire) == htons(54321) &&
                last_aux_unicast_ttl.load(std::memory_order_acquire) == 128);
        }
        close_socket(m5353);

        // Dual-stack AF_INET6 socket targeting IPv4-mapped CarPlay destinations:
        // multicast (::ffff:224.0.0.251:5353) and unicast mDNS (::ffff:peer:5353 /
        // bound 5353 -> ::ffff:peer:54321) must preserve CarPlay mDNS routing, while
        // ordinary DNS (::ffff:peer:53) still bypasses it.
        int ds6 = static_cast<int>(call(B_socket, {30 /* AF_INET6 */, uint64_t(SOCK_DGRAM), 0}).v0);
        int v6off = 0;
        (void)setsockopt(ds6, IPPROTO_IPV6, IPV6_V6ONLY, &v6off, sizeof v6off);
        auto write_v4mapped = [&](uint16_t dport_be, uint32_t ip_be) {
          uint8_t* a6 = gmem + kAddr;
          memset(a6, 0, 28);
          a6[0] = 28;
          a6[1] = 30;  // Darwin AF_INET6
          memcpy(a6 + 2, &dport_be, 2);
          a6[8 + 10] = 0xff;
          a6[8 + 11] = 0xff;
          memcpy(a6 + 8 + 12, &ip_be, 4);
        };
        auto send_via6 = [&](int sock, uint16_t dport_be, uint32_t ip_be, int explicit_hoplimit) {
          write_v4mapped(dport_be, ip_be);
          *P<iovec>(kPeer) = {gmem + kData, 1};
          if (explicit_hoplimit > 0) {
            const uint32_t cmsg[] = {16, IPPROTO_IPV6, 47 /* Darwin IPV6_HOPLIMIT */,
                                     static_cast<uint32_t>(explicit_hoplimit)};
            memcpy(gmem + kData + 16, cmsg, sizeof cmsg);
            *P<Header>(kLen) = {G(kAddr), 28, 0, P<iovec>(kPeer), 1, 0, G(kData + 16), sizeof cmsg, 0};
          } else {
            *P<Header>(kLen) = {G(kAddr), 28, 0, P<iovec>(kPeer), 1, 0, 0, 0, 0};
          }
          return call(B_sendmsg, {uint64_t(sock), G(kLen), 0});
        };
        const int binds_before_dns6 = wifi::binds;
        const int ucast_before_dns6 = aux_unicast_intercepted.load(std::memory_order_acquire);
        auto r_dns6 = send_via6(ds6, htons(53), peer_ip, 0);
        check("dual-stack ordinary DNS to ::ffff:peer:53 bypasses CarPlay mDNS auxiliary sender",
              !r_dns6.err && wifi::binds == binds_before_dns6 &&
              aux_unicast_intercepted.load(std::memory_order_acquire) == ucast_before_dns6 + 1 &&
              last_aux_unicast_src_port.load(std::memory_order_acquire) != htons(5353) &&
              last_aux_unicast_dst_port.load(std::memory_order_acquire) == htons(53));

        // Dual-stack route_carplay() fallback (non-mDNSResponder multicast and
        // mDNSResponder auxiliary-bind fallback) must classify IPv4-mapped destinations
        // without misreading AF_INET fields from sockaddr_in6 and inject CarPlay IP_PKTINFO,
        // while still honoring an explicit non-CarPlay IPV6_PKTINFO (e.g. lo0).
        {
          strcpy(g_exe_path, "/usr/libexec/airplayd");
          auto r_route_mc6 = send_via6(ds6, htons(5353), htonl(0xe00000fb), 0);
          check("dual-stack route_carplay injects CarPlay IP_PKTINFO for ::ffff:224.0.0.251:5353",
                !r_route_mc6.err &&
                last_aux_pktinfo_ifindex.load(std::memory_order_acquire) == static_cast<int>(real_ifindex) &&
                last_aux_pktinfo_src.load(std::memory_order_acquire) == real_ip);

          strcpy(g_exe_path, "/usr/sbin/mDNSResponder");
          wifi::bind_result = wifi::BindResult::kNotSent;
          auto r_fb_uc6 = send_via6(ds6, htons(5353), peer_ip, 0);
          wifi::bind_result = wifi::BindResult::kConfirmed;
          check("dual-stack unicast mDNS fallback injects CarPlay IP_PKTINFO for ::ffff:peer:5353",
                !r_fb_uc6.err &&
                last_aux_pktinfo_ifindex.load(std::memory_order_acquire) == static_cast<int>(real_ifindex) &&
                last_aux_pktinfo_src.load(std::memory_order_acquire) == real_ip);

          // Explicit IPV6_PKTINFO targeting lo0 (guest ifindex 1) stays off CarPlay.
          write_v4mapped(htons(5353), htonl(0xe00000fb));
          *P<iovec>(kPeer) = {gmem + kData, 1};
          uint8_t c6[32] = {};
          const uint32_t hdr6[] = {32, IPPROTO_IPV6, 46 /* Darwin IPV6_PKTINFO */};
          memcpy(c6, hdr6, sizeof hdr6);
          const uint32_t lo_if = 1;
          memcpy(c6 + 12 + 16, &lo_if, 4);
          memcpy(gmem + kData + 16, c6, sizeof c6);
          *P<Header>(kLen) = {G(kAddr), 28, 0, P<iovec>(kPeer), 1, 0, G(kData + 16), sizeof c6, 0};
          const int binds_before_lo6 = wifi::binds;
          auto r_lo6 = call(B_sendmsg, {uint64_t(ds6), G(kLen), 0});
          check("dual-stack mDNS with explicit lo0 IPV6_PKTINFO stays off CarPlay",
                !r_lo6.err && wifi::binds == binds_before_lo6 &&
                last_aux_pktinfo_ifindex.load(std::memory_order_acquire) == 0);
        }

        const int binds_before_qu6 = wifi::binds;
        auto r_qu6 = send_via6(ds6, htons(5353), peer_ip, 0);
        check("dual-stack unicast mDNS to ::ffff:peer:5353 routes via UDP 5353 auxiliary sender",
              !r_qu6.err && wifi::binds == binds_before_qu6 + 1 &&
              last_aux_unicast_src_port.load(std::memory_order_acquire) == htons(5353) &&
              last_aux_unicast_dst_port.load(std::memory_order_acquire) == htons(5353) &&
              last_aux_unicast_ttl.load(std::memory_order_acquire) == 255);

        const int mcast_before6 = aux_mdns_intercepted.load(std::memory_order_acquire);
        auto r_mc6 = send_via6(ds6, htons(5353), htonl(0xe00000fb), 0);
        check("dual-stack multicast mDNS to ::ffff:224.0.0.251:5353 routes via CarPlay auxiliary sender",
              !r_mc6.err && aux_mdns_intercepted.load(std::memory_order_acquire) == mcast_before6 + 1);
        close_socket(ds6);

        int ds6_5353 = static_cast<int>(call(B_socket, {30 /* AF_INET6 */, uint64_t(SOCK_DGRAM), 0}).v0);
        (void)setsockopt(ds6_5353, IPPROTO_IPV6, IPV6_V6ONLY, &v6off, sizeof v6off);
        (void)setsockopt(ds6_5353, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        (void)setsockopt(ds6_5353, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
        sockaddr_in6 bind6{};
        bind6.sin6_family = AF_INET6;
        bind6.sin6_port = htons(5353);
        bind6.sin6_addr = in6addr_any;
        if (bind(ds6_5353, reinterpret_cast<sockaddr*>(&bind6), sizeof bind6) == 0) {
          const int binds_before_leg6 = wifi::binds;
          auto r_leg6 = send_via6(ds6_5353, htons(54321), peer_ip, 128);
          check("dual-stack legacy unicast mDNS from UDP 5353 preserves routing and IPV6_HOPLIMIT",
                !r_leg6.err && wifi::binds == binds_before_leg6 + 1 &&
                last_aux_unicast_src_port.load(std::memory_order_acquire) == htons(5353) &&
                last_aux_unicast_dst_port.load(std::memory_order_acquire) == htons(54321) &&
                last_aux_unicast_ttl.load(std::memory_order_acquire) == 128);
        }
        close_socket(ds6_5353);
        trap::necp_reset(trap::NecpReset::Exec);
        intercept_aux_peer_ip.store(0, std::memory_order_release);
      }
    }
    intercept_aux_mdns_send.store(false, std::memory_order_release);
    if (blocker >= 0) close(blocker);
    close_socket(m);
  }

  // ServerSocketPairOpen: an IPv6 V6ONLY ephemeral bind stays off the CarPlay link,
  // while its companion IPv4 bind on that exact port is scoped onto the CarPlay link.
  strcpy(g_exe_path, "/usr/libexec/airplayd");
  int bpair = wifi::binds;
  int v6 = static_cast<int>(call(B_socket, {30 /* AF_INET6 */, uint64_t(SOCK_DGRAM), 0}).v0);
  int v6only = 1;
  (void)setsockopt(v6, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof v6only);
  uint8_t* p6 = gmem + kAddr;
  memset(p6, 0, 28);
  p6[0] = 28;
  p6[1] = 30;
  auto r6 = call(B_bind, {uint64_t(v6), G(kAddr), 28});
  sockaddr_in6 bound6{};
  socklen_t len6 = sizeof bound6;
  check("V6ONLY ephemeral bind stays off CarPlay link",
        !r6.err && wifi::binds == bpair && !getsockname(v6, reinterpret_cast<sockaddr*>(&bound6), &len6) &&
        bound6.sin6_port != 0);
  int v4 = open(SOCK_DGRAM);
  darwin_in(kAddr, bound6.sin6_port, 0);
  check("companion IPv4 bind on paired ephemeral port scopes onto CarPlay link",
        !call(B_bind, {uint64_t(v4), G(kAddr), 16}).err && wifi::binds == bpair + 1);
  close_socket(v4);
  close_socket(v6);

  wifi::active = {};
  strcpy(g_exe_path, "/data/local/tmp/idroid/socktest");
}

// Stop the old owner between the stale probe and unlink. Give the replacement
// a chance to bind, but release the old owner if the replacement waits for it.
static int closing_gate = -1;
extern "C" int __real_unlink(const char*);
extern "C" int __wrap_unlink(const char* path) {
  if (closing_gate >= 0) {
    if (write(closing_gate, "x", 1) != 1) _exit(2);
    readable(closing_gate, 250);
  }
  return __real_unlink(path);
}

static std::atomic<int> hook_connect_fd{-1};
static void (*connect_pre_hook)(int) = nullptr;
static void (*connect_post_hook)(int) = nullptr;
extern "C" int __real_connect(int, const struct sockaddr*, socklen_t);
extern "C" int __wrap_connect(int fd, const struct sockaddr* addr, socklen_t len) {
  const bool matched = (hook_connect_fd.load(std::memory_order_acquire) == fd && fd >= 0);
  if (matched && connect_pre_hook) connect_pre_hook(fd);
  int r = __real_connect(fd, addr, len);
  if (matched && connect_post_hook) {
    int saved = errno;
    connect_post_hook(fd);
    errno = saved;
  }
  return r;
}

static std::atomic<int> hook_accept4_fd{-1};
static void (*accept4_post_hook)(int, int) = nullptr;
extern "C" int __real_accept4(int, struct sockaddr*, socklen_t*, int);
extern "C" int __wrap_accept4(int fd, struct sockaddr* addr, socklen_t* len, int flags) {
  int r = __real_accept4(fd, addr, len, flags);
  if (r >= 0 && hook_accept4_fd.load(std::memory_order_acquire) == fd && fd >= 0 &&
      accept4_post_hook) {
    int saved = errno;
    accept4_post_hook(fd, r);
    errno = saved;
  }
  return r;
}

static bool can_bind_unix_pathname(const char* dir, const char* label) {
  sockaddr_un name{};
  name.sun_family = AF_UNIX;
  int len = snprintf(name.sun_path, sizeof name.sun_path, "%s/probe", dir);
  if (len < 0 || static_cast<size_t>(len) >= sizeof name.sun_path) {
    check(label, false);
    return false;
  }
  int probe = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  int bound = probe >= 0 ? bind(probe, reinterpret_cast<sockaddr*>(&name), sizeof name) : -1;
  int error = errno;
  if (probe >= 0) close(probe);
  if (bound < 0) {
    if (probe >= 0 && (error == EACCES || error == EPERM)) {
      printf("%s: skipped (host denies pathname socket binds)\n", label);
      return false;
    }
    check(label, false);
    return false;
  }
  unlink(name.sun_path);
  return true;
}

static void loopback_handoff() {
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char dir[4096];
  snprintf(dir, sizeof dir, "%s/idroid-loopback-XXXXXX", tmp);
  if (!mkdtemp(dir)) { check("loopback temporary directory", false); return; }
  if (!can_bind_unix_pathname(dir, "private UDP pathname socket probe")) {
    rmdir(dir);
    return;
  }
  test_root = dir;
  darwin_in(kAddr, htons(53), htonl(INADDR_LOOPBACK));
  auto claim = [](int fd) { return call(B_bind, {uint64_t(fd), G(kAddr), 16}).err; };
  auto retire = [](int fd) {
    int port = trap::net_lo_closing(fd);
    close(fd);
    trap::net_lo_closed(port);
  };
  int old = socket(AF_INET, SOCK_DGRAM, 0), next = socket(AF_INET, SOCK_DGRAM, 0);
  check("private UDP listener", claim(old) == 0);
  int alias = dup(old);
  retire(old);
  check("duplicate keeps port busy", alias >= 0 && claim(next) == darwin::err(EADDRINUSE));
  int port = trap::net_lo_closing(alias);
  close(alias);
  int gate[2];
  if (socketpair(AF_UNIX, SOCK_STREAM, 0, gate)) abort();
  pid_t child = fork();
  if (child < 0) abort();
  if (!child) {
    close(gate[0]);
    closing_gate = gate[1];
    trap::net_lo_closed(port);
    _exit(0);
  }
  close(gate[1]);
  check("old UDP owner about to unlink", readable(gate[0], 3000));
  check("private UDP retry binds", claim(next) == 0);
  close(gate[0]);
  int status;
  check("old UDP owner finished", waitpid(child, &status, 0) == child && status == 0);
  trap::net_lo_closed(port);  // duplicate cleanup after replacement
  int client = socket(AF_INET, SOCK_DGRAM, 0);
  auto delivered = [&](char query) {
    gmem[kData] = query;
    auto sent = call(B_sendto, {uint64_t(client), G(kData), 1, 0, G(kAddr), 16});
    char byte;
    return !sent.err && sent.v0 == 1 && recv(next, &byte, 1, MSG_DONTWAIT) == 1 && byte == query;
  };
  check("private UDP retry receives after old cleanup", delivered('Q'));
  retire(next);

  // Process death leaves a name but no socket. Reuse the client across restart.
  child = fork();
  if (child < 0) abort();
  if (!child) _exit(claim(socket(AF_INET, SOCK_DGRAM, 0)) == 0 ? 0 : 1);
  check("UDP listener exited without cleanup", waitpid(child, &status, 0) == child && status == 0);
  next = socket(AF_INET, SOCK_DGRAM, 0);
  check("private UDP receives after restart", claim(next) == 0 && delivered('R'));
  retire(client);
  retire(next);

  // Verify lo_convert routes primary socket and dup aliases through replace_matching_slot
  // while preserving each descriptor's FD_CLOEXEC flag and refreshing its inode.
  {
    auto lo_sock = call(B_socket, {2 /*AF_INET*/, SOCK_DGRAM, 0});
    check("lo_convert cloexec socket()", !lo_sock.err);
    if (!lo_sock.err) {
      int srv = static_cast<int>(lo_sock.v0);
      int clo_alias = fcntl(srv, F_DUPFD_CLOEXEC, 0);
      int plain_alias = dup(srv);
      check("lo_convert cloexec aliases created", clo_alias >= 0 && plain_alias >= 0);
      if (clo_alias >= 0 && plain_alias >= 0) {
        check("lo_convert mark primary FD_CLOEXEC", fcntl(srv, F_SETFD, FD_CLOEXEC) == 0);
        struct stat before{};
        check("lo_convert fstat before bind", fstat(srv, &before) == 0);
        trap::g_replaced_slots.clear();
        darwin_in(kAddr, htons(856), htonl(INADDR_LOOPBACK));
        auto bound = call(B_bind, {uint64_t(srv), G(kAddr), 16});
        check("lo_convert bind 127.0.0.1:856", !bound.err);
        struct stat after_srv{}, after_clo{}, after_plain{};
        check("lo_convert fstat after bind",
              fstat(srv, &after_srv) == 0 && fstat(clo_alias, &after_clo) == 0 &&
              fstat(plain_alias, &after_plain) == 0);
        check("lo_convert inode changed across all aliases",
              after_srv.st_ino != before.st_ino &&
              after_clo.st_dev == after_srv.st_dev && after_clo.st_ino == after_srv.st_ino &&
              after_plain.st_dev == after_srv.st_dev && after_plain.st_ino == after_srv.st_ino);
        check("lo_convert preserved per-fd FD_CLOEXEC flags",
              fcntl(srv, F_GETFD) == FD_CLOEXEC &&
              fcntl(clo_alias, F_GETFD) == FD_CLOEXEC &&
              fcntl(plain_alias, F_GETFD) == 0);
        auto saw = [&](int fd, bool expect_clo) {
          for (const auto& rec : trap::g_replaced_slots) {
            if (rec.target == fd && rec.old_dev == before.st_dev &&
                rec.old_ino == before.st_ino && rec.cloexec == expect_clo)
              return true;
          }
          return false;
        };
        check("lo_convert called replace_matching_slot for primary and aliases",
              saw(srv, true) && saw(clo_alias, true) && saw(plain_alias, false));
        int lo = trap::net_lo_closing(srv);
        trap::net_fd_closed(plain_alias);
        close(plain_alias);
        trap::net_fd_closed(clo_alias);
        close(clo_alias);
        trap::net_fd_closed(srv);
        close(srv);
        trap::net_lo_closed(lo);
      } else {
        if (clo_alias >= 0) close(clo_alias);
        if (plain_alias >= 0) close(plain_alias);
        trap::net_fd_closed(srv);
        close(srv);
      }
    }
  }

  check("private UDP names removed", rmdir(dir) == 0);
  test_root = "/";
}

// Publish the same rename as Android's NetworkLink. Stand in for epoll_main
// by dispatching the actual inotify event; no guest NECP call is involved.
static bool publish_route(bool up, uint32_t addr = 0x0a000001, uint32_t flags = 1, uint32_t gateway = 0) {
  std::string file = test_root + "/../network-v4";
  std::string tmp = file + ".tmp";
  int fd = open(tmp.c_str(), O_CREAT | O_WRONLY | O_TRUNC, 0600);
  if (fd < 0) return false;
  const uint32_t entry[] = {htonl(addr), htonl(0xffffff00), htonl(gateway), htonl(flags)};
  bool written = !up || write(fd, entry, sizeof entry) == sizeof entry;
  close(fd);
  if (!written) return false;
  route_addr = up ? htonl(addr) : 0;
  if (rename(tmp.c_str(), file.c_str())) return false;
  if (route_source < 0) return true;  // initial publication
  if (!readable(route_source, 1000)) return false;
  trap::necp_route_event();
  return true;
}

static void necp_monitor() {
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char dir[4096];
  snprintf(dir, sizeof dir, "%s/idroid-necp-XXXXXX", tmp);
  if (!mkdtemp(dir)) { check("NECP temporary directory", false); return; }
  test_root = std::string(dir) + "/root";
  check("NECP offline network", mkdir(test_root.c_str(), 0700) == 0 && publish_route(false));
  // F_GETLK must see a lock owned by another process, as with the Android panel.
  int ready[2], stop[2];
  if (pipe(ready) || pipe(stop)) abort();
  pid_t publisher = fork();
  if (publisher < 0) abort();
  if (!publisher) {
    close(ready[0]);
    close(stop[1]);
    int fd = open((std::string(dir) + "/network-dns.lock").c_str(), O_CREAT | O_RDWR, 0600);
    struct flock lock{};
    lock.l_type = F_WRLCK;
    lock.l_whence = SEEK_SET;
    char ok = fd >= 0 && fcntl(fd, F_SETLK, &lock) == 0;
    if (write(ready[1], &ok, 1) != 1) _exit(1);
    close(ready[1]);
    char done;
    (void)read(stop[0], &done, 1);
    _exit(ok ? 0 : 1);
  }
  close(ready[1]);
  close(stop[0]);
  char locked = 0;
  check("NECP publisher owns the route lock", read(ready[0], &locked, 1) == 1 && locked);
  close(ready[0]);
  const uint8_t params[] = {250, 4, 0, 0, 0, 0, 0, 0, 0};
  memcpy(gmem + kData, params, sizeof params);
  auto add = [](int fd) {
    return !call(B_necp_client_action, {uint64_t(fd), 1, G(kAddr), 16, G(kData), 9}).err;
  };
  auto consume = [](int fd, bool up, uint32_t* generation = nullptr, uint8_t* agent_uuid = nullptr) {
    // COPY_UPDATED_RESULT, wildcard. The first TLV holds the path flags.
    memset(gmem + kPeer, 0, 16);
    auto result = call(B_necp_client_action, {uint64_t(fd), 16, G(kPeer), 16, G(2048), 256});
    uint32_t flags = 0;
    memcpy(&flags, gmem + 2053, 4);
    if (generation) {
      if (result.v0 < 13 || gmem[2048 + result.v0 - 13] != 8) return false;
      memcpy(generation, gmem + 2048 + result.v0 - 8, 4);
    }
    bool saw_agent = false;
    uint32_t agent_gen = 0;
    for (size_t at = 0; at + 5 <= result.v0;) {
      uint32_t len = 0;
      memcpy(&len, gmem + 2048 + at + 1, 4);
      if (at + 5 + len > result.v0) return false;
      if (gmem[2048 + at] == 6 && len == 20) {
        saw_agent = true;
        memcpy(&agent_gen, gmem + 2048 + at + 5, 4);
        if (agent_uuid) memcpy(agent_uuid, gmem + 2048 + at + 9, 16);
      }
      at += 5 + len;
    }
    if (saw_agent != up) return false;
    if (generation && saw_agent && agent_gen != *generation) return false;
    // SATISFIED with IS_GLOBAL_INTERNET: a default route, not a local-only path.
    return !result.err && result.v0 >= 9 && gmem[2048] == 7 &&
           !!(flags & 0x20) == up && !!(flags & 0x100000) == up;
  };
  auto copy_agent = [](int fd, const uint8_t uuid[16], size_t cap, uint32_t* flags_out,
                       std::string* plist_out) {
    memcpy(gmem + kPeer, uuid, 16);
    memset(gmem + 2048, 0, cap);
    auto res = call(B_necp_client_action, {uint64_t(fd), 8, G(kPeer), 16, G(2048), cap});
    if (res.err) return res;
    if (flags_out) memcpy(flags_out, gmem + 2048 + 208, 4);
    if (plist_out) {
      uint32_t dlen = 0;
      memcpy(&dlen, gmem + 2048 + 212, 4);
      if (216u + dlen <= cap) plist_out->assign(reinterpret_cast<char*>(gmem + 2048 + 216), dlen);
    }
    return res;
  };
  auto details = [](int fd, uint32_t type, uint32_t flags, uint32_t generation = 0) {
    *P<uint32_t>(kPeer) = 4;
    auto result = call(B_necp_client_action, {uint64_t(fd), 9, G(kPeer), 4, G(2048), 48});
    return !result.err && !memcmp(gmem + 2048, "en0", 4) && *P<uint32_t>(2048 + 24) == 4 &&
           *P<uint32_t>(2048 + 32) == type && *P<uint32_t>(2048 + 40) == flags &&
           (!generation || *P<uint32_t>(2048 + 28) == generation);
  };
  auto a = call(B_necp_open, {}), b = call(B_necp_open, {});
  int first = int(a.v0), second = int(b.v0);
  check("NECP clients on two descriptors", !a.err && !b.err && add(first) && add(first) && add(second));
  check("NECP initial results drained", consume(first, false) && readable(first) &&
        consume(first, false) && consume(second, false) && !readable(first) && !readable(second));
  check("NECP offline en0 has no routed or DNS flags", details(first, 0, 0));
  {
    const uint8_t dns_uuid[16] = {
        0x69, 0x64, 0x72, 0x6f, 0x69, 0x64, 0x44, 0x4e,
        0x93, 0x41, 0x67, 0x65, 0x6e, 0x74, 0x00, 0x01,
    };
    check("NECP COPY_AGENT returns ENOENT while offline",
          copy_agent(first, dns_uuid, 2048, nullptr, nullptr).err == darwin::ENOENT_);
  }
  check("NECP idle monitors wake on reconnect", publish_route(true) && readable(first) && readable(second));
  check("NECP legacy record has a route but no transport", details(first, 0, 0x1400));
  uint8_t dns_uuid[16] = {};
  uint32_t dns_gen = 0;
  check("NECP all clients get the new route", consume(first, true, &dns_gen, dns_uuid) && readable(first) &&
        consume(first, true) && consume(second, true) && !readable(first) && !readable(second));
  {
    uint32_t aflags = 0;
    std::string plist;
    auto ok = copy_agent(first, dns_uuid, 2048, &aflags, &plist);
    const bool hdr_ok = !ok.err && !memcmp(gmem + 2048, dns_uuid, 16) &&
                        !strcmp(reinterpret_cast<char*>(gmem + 2048 + 16), "SystemConfig") &&
                        !strcmp(reinterpret_cast<char*>(gmem + 2048 + 48), "DNSAgent") && aflags == 3;
    const bool body_ok = plist.find("<key>InterfaceName</key><string>en0</string>") != std::string::npos &&
                         plist.find("<string>127.0.0.1</string>") != std::string::npos;
    check("NECP COPY_AGENT returns en0 DNSAgent plist with fallback resolver", hdr_ok && body_ok);
    uint8_t bogus[16] = {1, 2, 3};
    check("NECP COPY_AGENT rejects unknown UUID with ENOENT",
          copy_agent(first, bogus, 2048, nullptr, nullptr).err == darwin::ENOENT_);
    check("NECP COPY_AGENT rejects short buffer with EINVAL",
          copy_agent(first, dns_uuid, 216, nullptr, nullptr).err == darwin::EINVAL_);
    memcpy(gmem + kPeer, dns_uuid, 16);
    check("NECP COPY_AGENT rejects non-16-byte UUID with EINVAL",
          call(B_necp_client_action, {uint64_t(first), 8, G(kPeer), 8, G(2048), 2048}).err == darwin::EINVAL_);
  }
  {
    // Published host IPv4 DNS servers appear in the DNSAgent plist and advance the generation.
    std::string dns_file = std::string(dir) + "/network-dns";
    FILE* df = fopen(dns_file.c_str(), "w");
    bool wrote = df && fputs("8.8.8.8\n8.8.4.4\n", df) >= 0 && fclose(df) == 0;
    trap::necp_route_tick();
    uint32_t next_gen = 0;
    uint8_t next_uuid[16] = {};
    std::string plist;
    auto ok = copy_agent(first, dns_uuid, 2048, nullptr, &plist);
    check("NECP DNSAgent updates generation and NameServers from network-dns",
          wrote && readable(first) && consume(first, true, &next_gen, next_uuid) &&
          consume(first, true) && consume(second, true) && next_gen > dns_gen &&
          !memcmp(next_uuid, dns_uuid, 16) && !ok.err &&
          plist.find("<string>8.8.8.8</string><string>8.8.4.4</string>") != std::string::npos);
    unlink(dns_file.c_str());
    trap::necp_route_tick();
    check("NECP clearing network-dns drains update",
          consume(first, true) && consume(first, true) && consume(second, true));
  }
  check("NECP same route stays quiet", publish_route(true) && !readable(first) && !readable(second));
  check("NECP a new source on the same route wakes clients",
        publish_route(true, 0x0a000002) && readable(first) && readable(second));
  check("NECP all clients get the route's new source", consume(first, true) && readable(first) &&
        consume(first, true) && consume(second, true) && !readable(first) && !readable(second));
  // Keep the live source fixed throughout. The default bit is independent of
  // the transport, metering and host interface index in NetworkLink's last word.
  constexpr uint32_t ip = 0x0a000002, wifi = 0x0727, mobile = 0x076d;
  auto change = [&](uint32_t flags, bool up, uint32_t gateway = 0, uint32_t* generation = nullptr) {
    return publish_route(true, ip, flags, gateway) && readable(first) && readable(second) &&
           consume(first, up, generation) && consume(first, up) && consume(second, up) &&
           !readable(first) && !readable(second);
  };
  uint32_t before = 0, after = 0;
  check("route medium follows Wi-Fi bridge when transport is unknown", trap::network_route().media(true) == 0x80);
  check("NECP Wi-Fi default", change(wifi, true, 0, &before) && before && details(first, 3, 0x1400, before));
  check("NECP metered cellular replaces Wi-Fi at the same address and index",
        change(mobile, true, 0, &after) && after && after != before && details(first, 5, 0x1401, after));
  check("NECP repeat mobile snapshot stays quiet", publish_route(true, ip, mobile) &&
        !readable(first) && !readable(second));
  check("NECP cost alone changes", change(0x072d, true) && details(first, 5, 0x1400));
  check("NECP host index alone changes", change(0x082d, true));
  check("NECP nondefault publication keeps effective route reachability",
        change(0x082c, true) && details(first, 5, 0x1400));
  // The selected VPN can cover the probe while excluding reserved destinations.
  // Its real publisher replay emits 0x0864 (known/metered VPN, no full default).
  check("NECP selected VPN with route exclusions stays satisfied",
        change(0x0864, true) && details(first, 0, 0x1401));
  // 0x0825 is the real publisher's four-/2 VPN replay result, including default.
  check("NECP four-prefix VPN remains satisfied", change(0x0825, true) && details(first, 0, 0x1400));
  check("NECP VPN does not imply Wi-Fi or cellular", change(0x0805, true) && details(first, 0, 0x1400));
  check("NECP Ethernet path", change(0x0815, true) && details(first, 2, 0x1400));
  check("NECP return to Wi-Fi", change(wifi, true, 0x0a000001) && details(first, 3, 0x1400));
  check("NECP next hop alone changes", change(wifi, true, 0x0a000003));
  check("NECP metered Wi-Fi", change(0x0767, true, 0x0a000003) && details(first, 3, 0x1401));

  check("known cellular separates Wi-Fi control from the data medium",
        change(mobile, true) && trap::network_route().media(true) == 0x20);
  check("Wi-Fi restores its data medium", change(wifi, true) && trap::network_route().media(true) == 0x80);
  check("route returns to the legacy snapshot", change(1, true));
  int alias = dup(first);
  if (alias >= 0) trap::necp_duplicated(first, alias);
  // A brief route loss stays up within the 15-second grace period, recovers quietly,
  // and drops once the grace period expires.
  route_addr = 0;
  mock_time += 5 * commpage::kFrequency;
  trap::necp_route_tick();
  check("NECP transient route loss stays up", !readable(first) && !readable(second));
  route_addr = htonl(0x0a000002);
  mock_time += 2 * commpage::kFrequency;
  trap::necp_route_tick();
  check("NECP transient route recovery stays quiet", !readable(first) && !readable(second));
  // No rename: the panel has stopped with an old network-v4 file in place.
  route_addr = 0;
  mock_time += 15 * commpage::kFrequency;
  trap::necp_route_tick();
  check("NECP stale panel file", readable(first) && readable(second) && consume(second, false));
  trap::necp_before_fork();
  pid_t child = fork();
  trap::necp_after_fork(child >= 0, child == 0);
  if (child == 0) {
    trap::necp_reset(trap::NecpReset::Fork);
    _exit(consume(alias, false) && consume(alias, false) && !readable(alias) ? 0 : 1);
  }
  int status = 0;
  check("NECP child drains inherited alias", child > 0 && waitpid(child, &status, 0) == child &&
        WIFEXITED(status) && WEXITSTATUS(status) == 0 && !readable(first) && !consume(first, false));
  check("NECP parent wakes after child read", publish_route(true) && readable(first) &&
        consume(first, true) && consume(first, true) && consume(second, true));
  trap::net_fd_closed(first);
  close(first);
  int replacement = eventfd(0, EFD_NONBLOCK);
  check("NECP closed number reused", alias >= 0 && replacement == first);
  mock_time += 15 * commpage::kFrequency;
  check("NECP disconnect reaches only live descriptors", publish_route(false) &&
        !readable(replacement) && readable(alias) && readable(second) && consume(alias, false));
  trap::net_fd_closed(alias);
  trap::net_fd_closed(second);
  close(alias);
  close(second);
  close(replacement);
  check("NECP last close removes watch", fcntl(route_source, F_GETFD) == -1 && errno == EBADF);
  std::string v4 = std::string(dir) + "/network-v4";
  check("NECP failed snapshot withdrawn", unlink(v4.c_str()) == 0);
  std::string dns = std::string(dir) + "/network-dns";
  int policy = open(dns.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
  check("NECP retry policy published", policy >= 0 && close(policy) == 0);
  auto retry = call(B_necp_open, {});
  int waiting = int(retry.v0);
  check("NECP retry subscriber drains offline result",
        !retry.err && add(waiting) && consume(waiting, false) && !readable(waiting));
  // No rename or timer tick: a pending-result read must still probe the live route.
  route_addr = htonl(0x0a000002);
  check("NECP retry read sees recovery before publication", consume(waiting, true) && !readable(waiting));
  route_addr = 0;
  mock_time += 15 * commpage::kFrequency;
  check("NECP retry read observes loss after grace", consume(waiting, false) && !readable(waiting));
  check("NECP restored snapshot wakes idle retry subscriber",
        publish_route(true, 0x0a000002) && readable(waiting) && consume(waiting, true));
  route_addr = 0;
  mock_time += 15 * commpage::kFrequency;
  check("NECP second withdrawal reaches retry watch", unlink(v4.c_str()) == 0 && readable(route_source, 1000));
  trap::necp_route_event();
  check("NECP retry subscriber drains second loss", readable(waiting) && consume(waiting, false));
  route_addr = htonl(0x0a000002);
  check("NECP retry read survives repeated withdrawal", consume(waiting, true) && !readable(waiting));
  trap::net_fd_closed(waiting);
  close(waiting);
  // The fake epoll callback retains the last watch number after the kernel
  // closes it. Clear that test-only handle before the next initial publication.
  route_source = -1;
  check("NECP route restored for fresh subscription", publish_route(true, 0x0a000002));
  auto ordinary = call(B_necp_open, {});
  int present = int(ordinary.v0);
  check("NECP fresh published subscription drains route", !ordinary.err && add(present) && consume(present, true));
  const int probes_before = route_probes;
  (void)consume(present, true);
  check("NECP published subscription avoids retry polling", route_probes == probes_before);
  trap::net_fd_closed(present);
  close(present);
  unlink(v4.c_str());
  unlink(dns.c_str());
  close(stop[1]);
  int publisher_status = 0;
  check("NECP publisher exits", waitpid(publisher, &publisher_status, 0) == publisher && publisher_status == 0);
  unlink((std::string(dir) + "/network-dns.lock").c_str());
  route_source = -1;
  policy = open(dns.c_str(), O_CREAT | O_EXCL | O_WRONLY, 0600);
  check("NECP resource test empty panel policy", policy >= 0 && close(policy) == 0);
  // Reuse the original resource-limit fixture, independently of on-read polling:
  // trigger the later sample with the existing timer entry point.
  auto limited = [&](int slots) {
    pid_t child = fork();
    if (child == 0) {
      limited_probe = true;
      lazy_epoll = slots > 1;
      route_addr = htonl(0x0a000002);
      auto sub = call(B_necp_open, {});
      int fd = int(sub.v0), spare[3];
      rlimit limit{};
      if (sub.err || getrlimit(RLIMIT_NOFILE, &limit)) _exit(1);
      for (int i = 0; i < slots; ++i)
        if ((spare[i] = dup(fd)) < 0) _exit(2);
      limit.rlim_cur = spare[slots - 1] + 1;
      for (int i = 0; i < slots; ++i) close(spare[i]);
      if (setrlimit(RLIMIT_NOFILE, &limit) || !add(fd) || !consume(fd, true)) _exit(3);
      if (lazy_epoll && probe_epoll != spare[0]) _exit(4);
      if (slots < 3) _exit(route_source < 0 ? 0 : 5);
      if (route_source < 0 || call(B_necp_open, {}).err) _exit(6);
      route_addr = htonl(0x0a000003);
      trap::necp_route_tick();
      _exit(readable(fd) && consume(fd, true) && fcntl(route_source, F_GETFD) < 0 && errno == EBADF ? 0 : 7);
    }
    return child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  };
  check("NECP retry watch leaves the final socket slot for polling", limited(1));
  check("NECP lazy epoll takes priority over the retry watch", limited(2));
  check("NECP retry watch yields to a later probe under pressure", limited(3));
  unlink(dns.c_str());
  rmdir(test_root.c_str());
  rmdir(dir);
  test_root = "/";
}

// Connect to a port held but not listening. Each attempt leaves one real
// ECONNREFUSED for Darwin SO_ERROR, even if the caller asks for only a byte.
static void pending_error() {
  int server = socket(AF_INET, SOCK_STREAM, 0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t size = sizeof addr;
  if (server < 0 || bind(server, reinterpret_cast<sockaddr*>(&addr), size) ||
      getsockname(server, reinterpret_cast<sockaddr*>(&addr), &size)) {
    check("SO_ERROR setup", false);
    if (server >= 0) close(server);
    return;
  }
  auto once = [&](uint64_t dst, uint32_t len, int error = 0) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (fd < 0) return false;
    pollfd p{fd, POLLOUT, 0};
    bool ready = connect(fd, reinterpret_cast<sockaddr*>(&addr), size) == -1 && errno == EINPROGRESS &&
                 poll(&p, 1, 2000) == 1 && (p.revents & POLLERR);
    auto get = [&](uint64_t value, uint64_t length) {
      return call(B_getsockopt, {static_cast<uint64_t>(fd), 0xffff, 0x1007, value, length}).err;
    };
    // A failed length read precedes consumption. A failed value write follows it.
    bool ok = ready && get(G(kData), 0) == darwin::EFAULT_;
    *P<uint32_t>(kLen) = len;
    *P<int>(kData) = -1;
    ok = ok && get(dst, G(kLen)) == error;
    int expected = -1, refused = darwin::ECONNREFUSED_;
    uint32_t used = dst ? std::min<uint32_t>(len, sizeof refused) : 0;
    if (!error) memcpy(&expected, &refused, used);
    ok = ok && *P<uint32_t>(kLen) == (error ? len : used) && *P<int>(kData) == expected;
    *P<uint32_t>(kLen) = sizeof(int);
    ok = ok && !get(G(kData), G(kLen)) && !*P<int>(kData);
    close(fd);
    return ok;
  };
  check("SO_ERROR zero length consumes", once(G(kData), 0));
  check("SO_ERROR short translated prefix", once(G(kData), 1) && once(G(kData), 2) && once(G(kData), 3));
  check("SO_ERROR full and oversized", once(G(kData), 4) && once(G(kData), 8));
  check("SO_ERROR null value consumes", once(0, 4));
  check("SO_ERROR copyout fault consumes", once(1, 8, darwin::EFAULT_));
  close(server);
}

// Interface layouts and relative IPv4 order: XNU ip_savecontrol and
// copyout_control, apple-oss-distributions/xnu ac9718fb. Short buffers contain a
// byte prefix, including partial headers and zero padding. Exact record
// boundaries stop the copy before a later record, without MSG_CTRUNC.
static void ipv4_control_prefix() {
  int fd = static_cast<int>(call(B_socket, {2, SOCK_DGRAM, 0}).v0);
  sockaddr_in addr{};
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
  socklen_t size = sizeof addr;
  bool ready = fd >= 0 && bind(fd, reinterpret_cast<sockaddr*>(&addr), size) == 0 &&
               getsockname(fd, reinterpret_cast<sockaddr*>(&addr), &size) == 0;
  int ttl = 37, tos = 0x2a;
  ready = ready && setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl) == 0 &&
          setsockopt(fd, IPPROTO_IP, IP_TOS, &tos, sizeof tos) == 0;
  auto enable = [&](int opt, int value) {
    *P<int32_t>(kData) = value;
    return call(B_setsockopt, {static_cast<uint64_t>(fd), IPPROTO_IP,
                              static_cast<uint64_t>(opt), G(kData), 4}).err == 0;
  };
  for (int opt : {7, 20, 24, 26, 27}) ready = enable(opt, 1) && ready;
  check("IPv4 prefix receive options", ready);
  if (!ready) { if (fd >= 0) close(fd); return; }

  struct Header {
    uint64_t name;
    uint32_t name_len, pad0;
    iovec* iov;
    int32_t count, pad1;
    uint64_t control;
    uint32_t control_len, flags;
  };
  static_assert(sizeof(Header) == 48);
  const uint32_t dest[] = {16, IPPROTO_IP, 7, addr.sin_addr.s_addr};
  const uint32_t iface[] = {32, IPPROTO_IP, 20, 0x00011214, 0x00000318, 0x00306f6c, 0, 0};
  const uint32_t hop[] = {13, IPPROTO_IP, 24, 37};
  // Preserve the existing packet-info payload and interface mapping in this PR.
  const uint32_t pkt[] = {24, IPPROTO_IP, 26, 1, addr.sin_addr.s_addr, addr.sin_addr.s_addr};
  const uint32_t mark[] = {13, IPPROTO_IP, 27, 0x2a};
  auto sweep = [&](bool packet, bool traffic) {
    uint8_t expected[104];
    uint32_t total = 0;
    auto add = [&](const auto& record) {
      memcpy(expected + total, record, sizeof record);
      total += sizeof record;
    };
    add(dest); add(iface); add(hop);
    if (packet) add(pkt);
    if (traffic) add(mark);
    bool ok = true;
    int bad = 0;
    for (uint32_t room = 1; room <= total + 1; ++room) {
      auto& msg = *P<Header>(kAddr);
      *P<iovec>(kPeer) = {gmem + kLen, 1};
      msg = {0, 0, 0, P<iovec>(kPeer), 1, 0, G(kData), room, 0};
      memset(gmem + kData, 0xa5, sizeof expected + 2);
      if (sendto(fd, "p", 1, 0, reinterpret_cast<sockaddr*>(&addr), size) != 1) return false;
      if (!readable(fd, 1000)) return false;
      auto result = call(B_recvmsg, {static_cast<uint64_t>(fd), G(kAddr), 0x80});
      bool cut = false;
      for (uint32_t at = 0; at < total;) {
        uint32_t len;
        memcpy(&len, expected + at, 4);
        uint32_t space = (len + 3u) & ~3u;
        if (room > at && room < at + space) cut = true;
        at += space;
      }
      bool same = result.err == 0 && result.v0 == 1 && gmem[kLen] == 'p' &&
                  msg.control_len == std::min(room, total) && msg.flags == (cut ? 0x20u : 0u) &&
                  !memcmp(gmem + kData, expected, msg.control_len) && gmem[kData + room] == 0xa5;
      if (!same && bad++ < 3)
        printf("IPv4 prefix room=%u packet=%d tos=%d: len=%u flags=%x\n",
               room, packet, traffic, msg.control_len, msg.flags);
      ok = same && ok;
    }
    return ok;
  };
  check("IPv4 ordered control prefix at every capacity", sweep(true, true));
  check("IPv4 ordered prefix without IP_PKTINFO", enable(26, 0) && sweep(false, true));
  check("IPv4 ordered prefix with IP_RECVTOS off", enable(27, 0) && sweep(false, false));
  trap::net_fd_closed(fd);
  close(fd);
}

static void rights_control_truncation() {
  int pair[2], pipefd[2];
  if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair) != 0) { check("rights socket pair", false); return; }
  if (pipe(pipefd) != 0) { close(pair[0]); close(pair[1]); check("rights pipe", false); return; }
  bool ok = true;
  for (uint32_t room : {1u, 11u, 12u, 15u, 16u, 17u, 19u, 20u, 23u, 24u}) {
    int vacant[3];
    for (int& fd : vacant) fd = dup(pipefd[0]);
    for (int fd : vacant) close(fd);
    alignas(cmsghdr) uint8_t control[CMSG_SPACE(3 * sizeof(int))] = {};
    auto* c = reinterpret_cast<cmsghdr*>(control);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(3 * sizeof(int));
    const int sent[] = {pipefd[0], pipefd[0], pipefd[0]};
    memcpy(CMSG_DATA(c), sent, sizeof sent);
    char byte = 'r';
    iovec data = {&byte, 1};
    msghdr host{};
    host.msg_iov = &data;
    host.msg_iovlen = 1;
    host.msg_control = control;
    host.msg_controllen = sizeof control;
    if (sendmsg(pair[0], &host, 0) != 1) { ok = false; break; }
    struct Header { uint64_t name; uint32_t len, pad; iovec* iov; int32_t count, pad1;
                    uint64_t control; uint32_t control_len, flags; };
    *P<iovec>(kPeer) = {gmem + kLen, 1};
    auto& msg = *P<Header>(kAddr);
    msg = {0, 0, 0, P<iovec>(kPeer), 1, 0, G(kData), room, 0};
    memset(gmem + kData, 0xa5, 25);
    auto r = call(B_recvmsg, {static_cast<uint64_t>(pair[1]), G(kAddr), 0x80});
    uint32_t fit = room >= 12 ? std::min(3u, (room - 12) / 4) : 0;
    ok = r.err == 0 && r.v0 == 1 && msg.control_len == (fit ? 12 + fit * 4 : 0) &&
         msg.flags == (fit < 3 ? 0x20u : 0u) && gmem[kData + room] == 0xa5 && ok;
    if (fit && msg.control_len >= 12 + fit * 4) {
      auto* h = P<uint32_t>(kData);
      ok = h[0] == 12 + fit * 4 && h[1] == 0xffff && h[2] == SCM_RIGHTS && ok;
      for (uint32_t i = 0; i < fit; ++i) {
        int received = static_cast<int>(h[3 + i]);
        struct stat actual{}, expected{};
        ok = fstat(received, &actual) == 0 && fstat(pipefd[0], &expected) == 0 &&
             actual.st_dev == expected.st_dev && actual.st_ino == expected.st_ino && ok;
        trap::net_fd_closed(received);
        close(received);
      }
    }
    int available[3];
    for (int i = 0; i < 3; ++i) {
      available[i] = dup(pipefd[0]);
      ok = vacant[i] >= 0 && available[i] == vacant[i] && ok;
    }
    for (int fd : available) close(fd);  // All received descriptor slots are free again.
  }
  check("SCM_RIGHTS truncation keeps whole descriptors and closes omitted ones", ok);
  close(pipefd[0]); close(pipefd[1]); close(pair[0]); close(pair[1]);
}

// SO_SNDBUF and SO_RCVBUF read back as they were set, up to the firmware's
// kern.ipc.maxsockbuf (8 MiB), where Linux reads back twice what it kept. The sizes are the
// socket's: a duplicate shares them, however many other sockets set theirs, and a socket made
// later on the same descriptor number starts with the host's.
static void socket_buffer_sizes() {
  constexpr uint64_t kSndBuf = 0x1001, kRcvBuf = 0x1002;
  constexpr int32_t kSbMax = 8 * 1024 * 1024;
  // Each thread its own guest buffer (value at +0, length at +8).
  auto set = [](int fd, uint64_t opt, int32_t v, size_t buf = kData) {
    *P<int32_t>(buf) = v;
    return call(B_setsockopt, {static_cast<uint64_t>(fd), 0xffff, opt, G(buf), 4}).err;
  };
  auto get = [](int fd, uint64_t opt, size_t buf = kData) -> int64_t {
    *P<uint32_t>(buf + 8) = 4;
    *P<int32_t>(buf) = -1;
    auto r = call(B_getsockopt, {static_cast<uint64_t>(fd), 0xffff, opt, G(buf), G(buf + 8)});
    return r.err ? -static_cast<int64_t>(r.err) : *P<int32_t>(buf);
  };
  int u = static_cast<int>(call(B_socket, {2, SOCK_DGRAM, 0}).v0);
  check("SO_RCVBUF INT_MAX reads back kern.ipc.maxsockbuf (8 MiB)",
        u >= 0 && set(u, kRcvBuf, INT32_MAX) == 0 && get(u, kRcvBuf) == kSbMax);
  check("SO_SNDBUF 50000 reads back 50000, SO_RCVBUF unchanged",
        set(u, kSndBuf, 50000) == 0 && get(u, kSndBuf) == 50000 && get(u, kRcvBuf) == kSbMax);
  check("SO_RCVBUF 0 is EINVAL and changes nothing",
        set(u, kRcvBuf, 0) == darwin::EINVAL_ && get(u, kRcvBuf) == kSbMax);
  int alias = dup(u);
  trap::necp_duplicated(u, alias);
  check("a duplicate reads the sizes", get(alias, kRcvBuf) == kSbMax && get(alias, kSndBuf) == 50000);
  check("a size set through the duplicate reads back on the original",
        set(alias, kRcvBuf, 70000) == 0 && get(u, kRcvBuf) == 70000);
  for (int i = 0; i < 300; ++i) {
    int other = static_cast<int>(call(B_socket, {2, SOCK_DGRAM, 0}).v0);
    set(other, kRcvBuf, 4096 + i);
    close(other);
    trap::net_fd_closed(other);
  }
  check("the sizes stay after 300 other sockets set theirs",
        get(u, kRcvBuf) == 70000 && get(u, kSndBuf) == 50000);
  // Both sizes set at once from two threads: each keeps its own last value.
  std::thread snd([&] { for (int i = 1; i <= 2000; ++i) set(u, kSndBuf, 10000 + i, kData + 4096); });
  std::thread rcv([&] { for (int i = 1; i <= 2000; ++i) set(alias, kRcvBuf, 20000 + i, kData + 8192); });
  snd.join();
  rcv.join();
  check("SO_SNDBUF and SO_RCVBUF set at once from two threads",
        get(u, kSndBuf) == 12000 && get(alias, kRcvBuf) == 22000);
  close(alias);
  trap::net_fd_closed(alias);
  close(u);
  trap::net_fd_closed(u);
  int fresh = static_cast<int>(call(B_socket, {2, SOCK_DGRAM, 0}).v0);
  check("a new socket on the same descriptor number starts with the host's size",
        (fresh == u || fresh == alias) && get(fresh, kRcvBuf) != 22000 && get(fresh, kRcvBuf) > 0);
  close(fresh);
  trap::net_fd_closed(fresh);

  // One thread sets SO_RCVBUF while another closes the socket and makes a new one on the
  // number: a size the guest reads back is one the host socket was given (the new socket never
  // takes the old one's). Read the guest's value first, so a set between the two reads cannot
  // look like one.
  std::atomic<int> cur{static_cast<int>(call(B_socket, {2, SOCK_DGRAM, 0}).v0)};
  std::atomic<bool> done{false};
  std::thread setter([&] {
    while (!done.load(std::memory_order_acquire)) set(cur.load(), kRcvBuf, 30000, kData + 4096);
  });
  int phantom = 0;
  for (int i = 0; i < 3000; ++i) {
    int fd = cur.load();
    close(fd);
    trap::net_fd_closed(fd);
    int next = static_cast<int>(call(B_socket, {2, SOCK_DGRAM, 0}).v0);
    cur.store(next);
    int64_t guest = get(next, kRcvBuf, kData + 8192);
    int host = 0;
    socklen_t hn = sizeof host;
    getsockopt(next, SOL_SOCKET, SO_RCVBUF, &host, &hn);
    if (guest == 30000 && host != 60000) ++phantom;
  }
  done.store(true, std::memory_order_release);
  setter.join();
  close(cur.load());
  trap::net_fd_closed(cur.load());
  printf("  (%d of 3000 new sockets read back a size their host socket was not given)\n", phantom);
  check("a size set while the descriptor is closed and reused stays with the socket it was set on",
        phantom == 0);
}

static thread_local unsigned route_opens;
extern "C" FILE* __real_fopen(const char*, const char*);
extern "C" FILE* __wrap_fopen(const char* path, const char* mode) {
  if (!strcmp(path, "/proc/net/route") || !strcmp(path, "/proc/net/ipv6_route")) ++route_opens;
  return __real_fopen(path, mode);
}

static void route_fallback() {
  // With no source address, use the interface list even when proc_net is off limits.
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) != 0 || !list) return;
  freeifaddrs(list);
  route_opens = 0;
  unsigned index = trap::net_guest_ifindex_to_host(4);
  printf("  (en0 host index %u, %u route table opens)\n", index, route_opens);
#ifdef __ANDROID__
  const uid_t app_id = getuid() % 100000;
  if (android_get_device_api_level() >= 29 && app_id >= 10000 && app_id <= 19999) {
    check("no proc_net route reads from an Android app", route_opens == 0);
    return;
  }
#endif
  check("route table fallback outside the Android app sandbox", route_opens > 0);
}

int main() {
  setvbuf(stdout, nullptr, _IONBF, 0);
  if (!guest_map()) return 1;
  {
    void* sl = mmap(nullptr, sizeof(shm::Lock), PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sl == MAP_FAILED) return 1;
    trap::g_status_lock = static_cast<shm::Lock*>(sl);
  }
  // Must run before any test initializes bsd_net's process-local g_unix_peers cache:
  // simulate proc::init_first() mapping the shared slot before fork, then verify a
  // reaper whose g_unix_peers is still nullptr reclaims the killed child's records.
  (void)proc::shared_slot("unix-peers", 6 * 1024 * 1024);
  {
    int ready[2];
    if (pipe(ready) == 0) {
      trap::necp_before_fork(99);
      pid_t ch = fork();
      trap::necp_after_fork(ch >= 0, ch == 0);
      if (ch == 0) {
        proc::tl_guest_pid = 99;
        close(ready[0]);
        auto sp_r = call(B_socketpair, {1, SOCK_STREAM, 0, G(kData)});
        if (sp_r.err) _exit(2);
        (void)write(ready[1], "x", 1);
        _exit(0);  // intentionally exit without closing socketpair
      }
      close(ready[1]);
      if (ch > 0) {
        char b = 0;
        const bool got = read(ready[0], &b, 1) == 1;
        int st = 0;
        while (waitpid(ch, &st, 0) < 0 && errno == EINTR) {}
        trap::unix_peer_release_process(99);
        const auto st1 = trap::unix_peer_debug_stats();
        check("reaper with null g_unix_peers cache reclaims child refs",
              got && WIFEXITED(st) && WEXITSTATUS(st) == 0 &&
              st1.bound == 0 && st1.conn == 0 && st1.ref_nodes == 0 && st1.owners == 0);
      }
      close(ready[0]);
    }
  }
  route_fallback();
  loopback_handoff();
  check("numeric IPv6 DNS scope", trap::dns_scope_id("7") == 7 && trap::dns_scope_id("012") == 12);
  unsigned lo = if_nametoindex("lo");
  check("named IPv6 DNS scope", lo && trap::dns_scope_id("lo") == lo);
  check("invalid IPv6 DNS scope", !trap::dns_scope_id("") && !trap::dns_scope_id("0") &&
        !trap::dns_scope_id("2147483648") && !trap::dns_scope_id("4294967297"));
  necp_monitor();
  pending_error();
  ipv4_control_prefix();
  rights_control_truncation();
  socket_buffer_sizes();

  carplay_callbacks();
  carplay_unfiltered();

  // Exercise the Mac socket snapshots with a private table.
  static tcp_endpoints::Bucket buckets[tcp_endpoints::kBuckets]{};
  tcp_endpoints::buckets = buckets;
  // A listener on the loopback and one connection to it.
  trap::Sys r = call(B_socket, {2, SOCK_STREAM, 0});
  int listener = static_cast<int>(r.v0);
  check("socket(AF_INET, SOCK_STREAM)", r.err == 0 && listener >= 0);
  darwin_in(kAddr, 0, htonl(INADDR_LOOPBACK));
  r = call(B_bind, {static_cast<uint64_t>(listener), G(kAddr), 16});
  check("bind(127.0.0.1:0)", r.err == 0);
  *P<uint32_t>(kLen) = 16;
  r = call(B_getsockname, {static_cast<uint64_t>(listener), G(kAddr), G(kLen)});
  uint16_t port = 0;
  memcpy(&port, gmem + kAddr + 2, sizeof port);
  check("getsockname", r.err == 0 && port != 0);
  r = call(B_listen, {static_cast<uint64_t>(listener), 8});
  check("listen", r.err == 0);

  int client = static_cast<int>(call(B_socket, {2, SOCK_STREAM, 0}).v0);
  darwin_in(kAddr, port, htonl(INADDR_LOOPBACK));
  r = call(B_connect, {static_cast<uint64_t>(client), G(kAddr), 16});
  check("connect to the listener", r.err == 0);
  *P<uint32_t>(kLen) = 16;
  r = call(B_accept, {static_cast<uint64_t>(listener), G(kPeer), G(kLen)});
  int server = static_cast<int>(r.v0);
  check("accept", r.err == 0 && server >= 0);

  // The urgent byte arrives first, then a normal one. A recv that asks for the urgent
  // byte must get it, not the normal byte that follows it in the stream.
  const char urgent = 'A', normal = 'B';
  check("send an urgent byte", send(client, &urgent, 1, MSG_OOB) == 1);
  check("send a normal byte", send(client, &normal, 1, 0) == 1);
  memset(gmem + kData, 0, 16);
  r = call(B_recvfrom, {static_cast<uint64_t>(server), G(kData), 4, 0x1 /* Darwin MSG_OOB */, 0, 0});
  check("recv(MSG_OOB) returns the urgent byte",
        r.err == 0 && r.v0 == 1 && *P<char>(kData) == urgent);

  struct stat socket_id{};
  tcp_endpoints::Tuple tuple{};
  check("connected TCP snapshot", !fstat(client, &socket_id) && tcp_endpoints::lookup(socket_id, tuple) &&
        tuple.state == 4 && tuple.remote_port == port);
  int alias = dup(client);
  check("replace a duplicate with the listener", alias >= 0 && dup2(listener, alias) == alias);
  tcp_endpoints::disconnected(alias, socket_id);
  check("reused fd keeps original snapshot intact", tcp_endpoints::lookup(socket_id, tuple));
  close(alias);
  linger reset{1, 0};
  check("request a peer reset", !setsockopt(server, SOL_SOCKET, SO_LINGER, &reset, sizeof reset));
  close(server);
  pollfd ready{client, POLLIN, 0};
  check("peer reset received", poll(&ready, 1, 1000) == 1 && (ready.revents & POLLERR));
  tcp_endpoints::connected(client);
  check("no stale TCP snapshot after reset", !tcp_endpoints::lookup(socket_id, tuple));
  tcp_endpoints::buckets = nullptr;
  close(client);
  close(listener);

  // Verify Darwin socket options and batched sendmsg_x / recvmsg_x datagrams.
  {
    int u = static_cast<int>(call(B_socket, {2, SOCK_DGRAM, 0}).v0);
    darwin_in(kAddr, 0, htonl(INADDR_LOOPBACK));
    r = call(B_bind, {static_cast<uint64_t>(u), G(kAddr), 16});
    *P<uint32_t>(kLen) = 16;
    call(B_getsockname, {static_cast<uint64_t>(u), G(kAddr), G(kLen)});
    check("UDP socket for batch/sockopt", u >= 0 && r.err == 0);

    // Mapped IP_TTL, advisory IP_BOUND_IF, and unknown option rejection.
    int ttl = 42, got = 0;
    *P<int>(kData) = ttl;
    r = call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 4 /*IP_TTL*/, G(kData), sizeof(int)});
    *P<uint32_t>(kLen) = sizeof(int);
    auto r2 = call(B_getsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 4 /*IP_TTL*/, G(kData + 16), G(kLen)});
    got = *P<int>(kData + 16);
    check("IP_TTL round trip", r.err == 0 && r2.err == 0 && got == ttl);

    *P<int>(kData) = 4;
    r = call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 25 /*IP_BOUND_IF*/, G(kData), sizeof(int)});
    *P<uint32_t>(kLen) = sizeof(int);
    r2 = call(B_getsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 25 /*IP_BOUND_IF*/, G(kData + 16), G(kLen)});
    check("advisory IP_BOUND_IF", r.err == 0 && r2.err == 0 && *P<int>(kData + 16) == 0);

    r = call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 0x7f, G(kData), sizeof(int)});
    *P<uint32_t>(kLen) = sizeof(int);
    r2 = call(B_getsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 0x7f, G(kData + 16), G(kLen)});
    check("unknown sockopt refused", r.err == darwin::ENOPROTOOPT_ && r2.err == darwin::ENOPROTOOPT_);

    // sendmsg_x sends 2 datagrams; recvmsg_x with 3 slots receives 2 without blocking on the 3rd.
    struct MsghdrX {
      uint64_t name;
      uint32_t name_len, pad0;
      uint64_t iov;
      int32_t count, pad1;
      uint64_t control;
      uint32_t control_len, flags;
      uint64_t datalen;
    };
    static_assert(sizeof(MsghdrX) == 56);
    memcpy(gmem + 4096, "hello", 5);
    memcpy(gmem + 4112, "world!", 6);
    auto* siov = P<iovec>(4200);
    siov[0] = {gmem + 4096, 5};
    siov[1] = {gmem + 4112, 6};
    auto* smsg = P<MsghdrX>(4400);
    memset(smsg, 0, 2 * sizeof(MsghdrX));
    for (int i = 0; i < 2; ++i) {
      smsg[i].name = G(kAddr);
      smsg[i].name_len = 16;
      smsg[i].iov = G(4200 + i * sizeof(iovec));
      smsg[i].count = 1;
    }
    r = call(B_sendmsg_x, {static_cast<uint64_t>(u), G(4400), 2, 0});
    check("sendmsg_x batch of 2", r.err == 0 && r.v0 == 2 && smsg[0].datalen == 5 && smsg[1].datalen == 6);

    memset(gmem + 4608, 0, 64);
    auto* riov = P<iovec>(4736);
    for (int i = 0; i < 3; ++i) riov[i] = {gmem + 4608 + i * 16, 16};
    auto* rmsg = P<MsghdrX>(4864);
    memset(rmsg, 0, 3 * sizeof(MsghdrX));
    for (int i = 0; i < 3; ++i) {
      rmsg[i].iov = G(4736 + i * sizeof(iovec));
      rmsg[i].count = 1;
    }
    r = call(B_recvmsg_x, {static_cast<uint64_t>(u), G(4864), 3, 0});
    check("recvmsg_x partial batch of 2/3",
          r.err == 0 && r.v0 == 2 && rmsg[0].datalen == 5 && rmsg[1].datalen == 6 &&
          memcmp(gmem + 4608, "hello", 5) == 0 && memcmp(gmem + 4624, "world!", 6) == 0);

    // Compare the guest send path with the metadata on the actual UDP packet.
    // Darwin takes the first int's low byte, rather than rejecting its high bits
    // or forwarding two TOS records for Linux to apply in the opposite order.
    int one = 1;
    check("UDP TOS receive fixture", setsockopt(u, IPPROTO_IP, IP_RECVTOS, &one, sizeof one) == 0);
    auto tos_packet = [&](int count, int first, int second, int expected, int first_len = 16) {
      const int control[] = {first_len, IPPROTO_IP, 3, first, 16, IPPROTO_IP, 3, second};
      memcpy(gmem + 5104, control, sizeof control);
      smsg[0].control = count ? G(5104) : 0;
      smsg[0].control_len = count * 16;
      auto sent = call(B_sendmsg, {static_cast<uint64_t>(u), G(4400), 0});
      char payload[16];
      alignas(cmsghdr) uint8_t metadata[64]{};
      iovec io{payload, sizeof payload};
      msghdr received{};
      received.msg_iov = &io;
      received.msg_iovlen = 1;
      received.msg_control = metadata;
      received.msg_controllen = sizeof metadata;
      ssize_t n = recvmsg(u, &received, MSG_DONTWAIT);
      if (sent.err || sent.v0 != 5 || n != 5 || memcmp(payload, "hello", 5)) return false;
      for (cmsghdr* c = CMSG_FIRSTHDR(&received); c; c = CMSG_NXTHDR(&received, c))
        if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS && c->cmsg_len == CMSG_LEN(1))
          return *CMSG_DATA(c) == expected;
      return false;
    };
    check("IP_TOS takes the low byte of a positive int", tos_packet(1, 0x12a, 0, 0x2a));
    check("IP_TOS takes the low byte of a negative int", tos_packet(1, -2147483606, 0, 0x2a));
    check("IP_TOS uses the first record", tos_packet(2, 0x2a, 4, 0x2a));
    check("IP_TOS ignores a short payload", tos_packet(1, 0x2a, 0, 0, 13));
    check("IP_TOS finds an int after a short payload", tos_packet(2, 0x2a, 4, 4, 13));
    check("IP_TOS does not persist to an unmarked packet", tos_packet(0, 0, 0, 0));
    close(u);
  }

  // Verify ntstat control socket subscription, REM_SRC suppression, and Exec peer cleanup.
  {
    r = call(B_socket, {32 /*PF_SYSTEM*/, SOCK_DGRAM, 2 /*SYSPROTO_CONTROL*/});
    int ctl = static_cast<int>(r.v0);
    check("socket(PF_SYSTEM, SYSPROTO_CONTROL)", r.err == 0 && ctl >= 0);
    // sockaddr_ctl: len=32, family=32, ss_sysaddr=2, sc_id=2 (com.apple.network.statistics)
    uint8_t sctl[32] = {};
    sctl[0] = 32;
    sctl[1] = 32;
    uint16_t sysaddr = 2;
    uint32_t sc_id = 2;
    memcpy(sctl + 2, &sysaddr, 2);
    memcpy(sctl + 4, &sc_id, 4);
    memcpy(gmem + kAddr, sctl, sizeof sctl);
    r = call(B_connect, {static_cast<uint64_t>(ctl), G(kAddr), sizeof sctl});
    check("connect(ntstat)", r.err == 0);

    // ADD_ALL_SRCS for TCP (provider 2), context=1
    uint8_t add_req[40] = {};
    uint64_t ctx = 1;
    uint32_t mtype = 1002;
    uint16_t mlen = 40;
    uint32_t prov = 2;
    memcpy(add_req + 0, &ctx, 8);
    memcpy(add_req + 8, &mtype, 4);
    memcpy(add_req + 12, &mlen, 2);
    memcpy(add_req + 32, &prov, 4);
    memcpy(gmem + kData, add_req, sizeof add_req);
    r = call(B_sendto, {static_cast<uint64_t>(ctl), G(kData), sizeof add_req, 0, 0, 0});
    check("ntstat ADD_ALL_SRCS", r.err == 0 && r.v0 == sizeof add_req);

    uint8_t pkt[1024] = {};
    ssize_t n1 = recv(ctl, pkt, sizeof pkt, MSG_DONTWAIT);
    uint32_t t1 = 0;
    uint64_t srcref = 0;
    if (n1 >= 32) {
      memcpy(&t1, pkt + 8, 4);
      memcpy(&srcref, pkt + 16, 8);
    }
    check("ntstat emits SRC_ADDED for pid 42", n1 == 32 && t1 == 10001 && srcref == ((2ull << 32) | 42u));
    ssize_t n2 = recv(ctl, pkt, sizeof pkt, MSG_DONTWAIT);
    uint32_t t2 = 0;
    if (n2 >= 16) memcpy(&t2, pkt + 8, 4);
    check("ntstat emits SUCCESS after ADD_ALL_SRCS", n2 == 16 && t2 == 0);

    // REM_SRC must keep the source suppressed on subsequent GET_UPDATE(ALL).
    uint8_t rem_req[24] = {};
    ctx = 2;
    mtype = 1003;
    mlen = 24;
    memcpy(rem_req + 0, &ctx, 8);
    memcpy(rem_req + 8, &mtype, 4);
    memcpy(rem_req + 12, &mlen, 2);
    memcpy(rem_req + 16, &srcref, 8);
    memcpy(gmem + kData, rem_req, sizeof rem_req);
    r = call(B_sendto, {static_cast<uint64_t>(ctl), G(kData), sizeof rem_req, 0, 0, 0});
    check("ntstat REM_SRC", r.err == 0);
    // Drain SRC_REMOVED + SUCCESS.
    recv(ctl, pkt, sizeof pkt, MSG_DONTWAIT);
    recv(ctl, pkt, sizeof pkt, MSG_DONTWAIT);

    uint8_t upd_req[24] = {};
    ctx = 3;
    mtype = 1007;  // GET_UPDATE
    mlen = 24;
    uint64_t all_ref = ~0ull;
    memcpy(upd_req + 0, &ctx, 8);
    memcpy(upd_req + 8, &mtype, 4);
    memcpy(upd_req + 12, &mlen, 2);
    memcpy(upd_req + 16, &all_ref, 8);
    memcpy(gmem + kData, upd_req, sizeof upd_req);
    r = call(B_sendto, {static_cast<uint64_t>(ctl), G(kData), sizeof upd_req, 0, 0, 0});
    check("ntstat GET_UPDATE after REM_SRC", r.err == 0);
    ssize_t n3 = recv(ctl, pkt, sizeof pkt, MSG_DONTWAIT);
    uint32_t t3 = 0;
    if (n3 >= 16) memcpy(&t3, pkt + 8, 4);
    check("REM_SRC suppresses re-announcement on GET_UPDATE", n3 == 16 && t3 == 0);

    // Exec reset must close the kernel peer end so a send to it fails with ECONNREFUSED.
    trap::necp_reset(trap::NecpReset::Exec);
    errno = 0;
    ssize_t s4 = send(ctl, "x", 1, MSG_DONTWAIT | MSG_NOSIGNAL);
    check("Exec closes ntstat peer", s4 < 0 && errno == ECONNREFUSED);
    close(ctl);
  }

  auto test_csum16 = [](const uint8_t* data, size_t len) -> uint16_t {
    uint32_t sum = 0;
    size_t i = 0;
    for (; i + 1 < len; i += 2) {
      uint16_t w = 0;
      memcpy(&w, data + i, 2);
      sum += w;
    }
    if (i < len) sum += data[i];
    while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
  };

  struct DarwinMsghdr {
    uint64_t name;
    uint32_t name_len, pad0;
    uint64_t iov;
    int32_t count, pad1;
    uint64_t control;
    uint32_t control_len, flags;
  };
  static_assert(sizeof(DarwinMsghdr) == 48);

  // Verify IPv4 multicast options, individual receive-option getters, shared SocketMeta across
  // dup()/necp_duplicated(), and per-fd ancillary cmsg demux (IP_PKTINFO, IP_RECVDSTADDR,
  // IP_RECVIF sockaddr_dl, and 1-byte IP_RECVTTL).
  {
    int u = static_cast<int>(call(B_socket, {2, SOCK_DGRAM, 0}).v0);
    darwin_in(kAddr, 0, htonl(INADDR_LOOPBACK));
    r = call(B_bind, {static_cast<uint64_t>(u), G(kAddr), 16});
    *P<uint32_t>(kLen) = 16;
    call(B_getsockname, {static_cast<uint64_t>(u), G(kAddr), G(kLen)});
    check("UDP socket for cmsg/multicast", u >= 0 && r.err == 0);

    auto getopt_int = [&](int fd, int level, int opt) -> int {
      *P<uint32_t>(kLen) = 4;
      *P<int32_t>(kData + 32) = -1;
      auto gr = call(B_getsockopt, {static_cast<uint64_t>(fd), static_cast<uint64_t>(level),
                                    static_cast<uint64_t>(opt), G(kData + 32), G(kLen)});
      return gr.err == 0 ? *P<int32_t>(kData + 32) : -999;
    };

    check("IP_MULTICAST_IF initially uses the default address", getopt_int(u, IPPROTO_IP, 9) == 0);
    *P<uint32_t>(kData) = htonl(INADDR_LOOPBACK);
    auto select_multicast = call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 9, G(kData), 4});
    check("IP_MULTICAST_IF returns the selected IPv4 address",
          !select_multicast.err && static_cast<uint32_t>(getopt_int(u, IPPROTO_IP, 9)) == htonl(INADDR_LOOPBACK));

    // 1-byte IP_MULTICAST_TTL and 132-byte #pragma pack(4) MCAST_JOIN_GROUP / MCAST_LEAVE_GROUP on lo0 (ifindex 1).
    *P<uint8_t>(kData) = 3;
    r = call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 10 /*IP_MULTICAST_TTL*/, G(kData), 1});
    check("IP_MULTICAST_TTL 1-byte set / int get", r.err == 0 && getopt_int(u, IPPROTO_IP, 10) == 3);

    uint8_t greq[132] = {};
    uint32_t lo_if = 1;
    memcpy(greq, &lo_if, 4);
    greq[4] = 16;
    greq[5] = 2;  // Darwin AF_INET
    uint32_t mdns_v4 = htonl(0xe00000fbu);  // 224.0.0.251
    memcpy(greq + 8, &mdns_v4, 4);
    memcpy(gmem + kData, greq, sizeof greq);
    r = call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 80 /*MCAST_JOIN_GROUP*/, G(kData), sizeof greq});
    auto r2 = call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 81 /*MCAST_LEAVE_GROUP*/, G(kData), sizeof greq});
    check("MCAST_JOIN_GROUP / MCAST_LEAVE_GROUP on lo0", r.err == 0 && r2.err == 0);

    // Individual receive-option getters and shared SocketMeta across dup().
    *P<int32_t>(kData) = 1;
    check("enable IP_RECVIF only", call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 20, G(kData), 4}).err == 0);
    check("IP_RECVIF getter stays distinct from IP_RECVDSTADDR and IP_PKTINFO",
          getopt_int(u, IPPROTO_IP, 20) == 1 && getopt_int(u, IPPROTO_IP, 7) == 0 &&
              getopt_int(u, IPPROTO_IP, 26) == 0);

    int u_dup = dup(u);
    trap::necp_duplicated(u, u_dup);
    check("IP_MULTICAST_IF retains the selected address across dup",
          u_dup >= 0 && static_cast<uint32_t>(getopt_int(u_dup, IPPROTO_IP, 9)) == htonl(INADDR_LOOPBACK));
    *P<uint32_t>(kData) = 0;
    check("IP_MULTICAST_IF reset through alias updates the original",
          !call(B_setsockopt, {static_cast<uint64_t>(u_dup), IPPROTO_IP, 9, G(kData), 4}).err &&
          getopt_int(u, IPPROTO_IP, 9) == 0);
    *P<int32_t>(kData) = 1;
    check("enable IP_RECVDSTADDR on dup alias",
          u_dup >= 0 && call(B_setsockopt, {static_cast<uint64_t>(u_dup), IPPROTO_IP, 7, G(kData), 4}).err == 0);
    check("dup alias shares receive-option mask with original fd",
          getopt_int(u, IPPROTO_IP, 20) == 1 && getopt_int(u, IPPROTO_IP, 7) == 1 &&
              getopt_int(u, IPPROTO_IP, 26) == 0);

    // Send one datagram and receive via original fd `u`: must see IP_RECVIF + IP_RECVDSTADDR, NOT IP_PKTINFO.
    memcpy(gmem + 4096, "dup!", 4);
    r = call(B_sendto, {static_cast<uint64_t>(u_dup), G(4096), 4, 0, G(kAddr), 16});
    *P<iovec>(4432) = {gmem + 4400, 16};
    memset(gmem + 4500, 0, 256);
    auto* rmsg = P<DarwinMsghdr>(4800);
    memset(rmsg, 0, sizeof *rmsg);
    rmsg->iov = G(4432);
    rmsg->count = 1;
    rmsg->control = G(4500);
    rmsg->control_len = 256;
    bool dup_rd = readable(u, 1000);
    auto rr = dup_rd ? call(B_recvmsg, {static_cast<uint64_t>(u), G(4800), 0}) : trap::Sys::fail(-1);
    bool saw_pkt = false, saw_dst = false, saw_if = false;
    if (rr.err == 0) {
      for (uint32_t at = 0; at + 12 <= rmsg->control_len;) {
        uint32_t clen = 0;
        int32_t clevel = 0, ctype = 0;
        memcpy(&clen, gmem + 4500 + at, 4);
        memcpy(&clevel, gmem + 4500 + at + 4, 4);
        memcpy(&ctype, gmem + 4500 + at + 8, 4);
        if (clen < 12 || at + clen > rmsg->control_len) break;
        if (clevel == IPPROTO_IP && ctype == 26) saw_pkt = true;
        if (clevel == IPPROTO_IP && ctype == 7) saw_dst = true;
        if (clevel == IPPROTO_IP && ctype == 20) saw_if = true;
        at += (clen + 3u) & ~3u;
      }
    }
    check("recvmsg across dup alias delivers IP_RECVIF+IP_RECVDSTADDR without IP_PKTINFO",
          dup_rd && rr.err == 0 && rr.v0 == 4 && saw_if && saw_dst && !saw_pkt);

    // Closing the duplicate leaves the surviving descriptor's shared state intact.
    trap::net_fd_closed(u_dup);
    close(u_dup);
    check("closing dup alias preserves surviving socket metadata",
          getopt_int(u, IPPROTO_IP, 20) == 1 && getopt_int(u, IPPROTO_IP, 7) == 1);

    // Enable IP_PKTINFO (26) and IP_RECVTTL (24) as well.
    *P<int32_t>(kData) = 1;
    check("enable IP_PKTINFO", call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 26, G(kData), 4}).err == 0);
    check("enable IP_RECVTTL", call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 24, G(kData), 4}).err == 0);
    *P<int32_t>(kData) = 37;
    check("set IP_TTL=37", call(B_setsockopt, {static_cast<uint64_t>(u), IPPROTO_IP, 4, G(kData), 4}).err == 0);

    // Send a datagram with an outbound Darwin IP_PKTINFO cmsg (ifindex=1 lo0, spec_dst=127.0.0.1).
    memcpy(gmem + 4096, "cmsg!", 5);
    *P<iovec>(4128) = {gmem + 4096, 5};
    uint8_t scmsg[24] = {};
    uint32_t sclen = 24;
    int32_t slevel = IPPROTO_IP, stype = 26 /*Darwin IP_PKTINFO*/;
    uint32_t sif = 1, sloop = htonl(INADDR_LOOPBACK);
    memcpy(scmsg + 0, &sclen, 4);
    memcpy(scmsg + 4, &slevel, 4);
    memcpy(scmsg + 8, &stype, 4);
    memcpy(scmsg + 12, &sif, 4);
    memcpy(scmsg + 16, &sloop, 4);
    memcpy(gmem + 4200, scmsg, sizeof scmsg);

    auto* smsg = P<DarwinMsghdr>(4300);
    memset(smsg, 0, sizeof *smsg);
    smsg->name = G(kAddr);
    smsg->name_len = 16;
    smsg->iov = G(4128);
    smsg->count = 1;
    smsg->control = G(4200);
    smsg->control_len = sizeof scmsg;
    r = call(B_sendmsg, {static_cast<uint64_t>(u), G(4300), 0});
    check("sendmsg with outbound IP_PKTINFO cmsg", r.err == 0 && r.v0 == 5);

    memset(gmem + 4400, 0, 16);
    *P<iovec>(4432) = {gmem + 4400, 16};
    memset(gmem + 4500, 0, 256);
    memset(rmsg, 0, sizeof *rmsg);
    rmsg->iov = G(4432);
    rmsg->count = 1;
    rmsg->control = G(4500);
    rmsg->control_len = 256;
    bool cmsg_rd = (r.err == 0 && readable(u, 1000));
    r = cmsg_rd ? call(B_recvmsg, {static_cast<uint64_t>(u), G(4800), 0}) : trap::Sys::fail(-1);

    bool got_pktinfo = false, got_dstaddr = false, got_recvif = false, got_recvttl = false;
    const uint8_t* cb = gmem + 4500;
    if (r.err == 0) {
      for (uint32_t at = 0; at + 12 <= rmsg->control_len;) {
        uint32_t clen = 0;
        int32_t clevel = 0, ctype = 0;
        memcpy(&clen, cb + at, 4);
        memcpy(&clevel, cb + at + 4, 4);
        memcpy(&ctype, cb + at + 8, 4);
        if (clen < 12 || at + clen > rmsg->control_len) break;
        const uint8_t* cd = cb + at + 12;
        if (clevel == IPPROTO_IP && ctype == 26 && clen == 24) {
          uint32_t gif = 0, gdst = 0;
          memcpy(&gif, cd, 4);
          memcpy(&gdst, cd + 8, 4);
          got_pktinfo = (gif == 1 && gdst == htonl(INADDR_LOOPBACK));
        } else if (clevel == IPPROTO_IP && ctype == 7 && clen == 16) {
          uint32_t gdst = 0;
          memcpy(&gdst, cd, 4);
          got_dstaddr = (gdst == htonl(INADDR_LOOPBACK));
        } else if (clevel == IPPROTO_IP && ctype == 20 && clen == 32) {
          uint16_t sdl_idx = 0;
          memcpy(&sdl_idx, cd + 2, 2);
          got_recvif = (cd[0] == 20 && cd[1] == 18 /*AF_LINK*/ && sdl_idx == 1 &&
                        memcmp(cd + 8, "lo0", 3) == 0);
        } else if (clevel == IPPROTO_IP && ctype == 24 && clen == 13) {
          got_recvttl = (cd[0] == 37);
        }
        at += (clen + 3u) & ~3u;
      }
    }
    check("recvmsg demuxes IP_PKTINFO, IP_RECVDSTADDR, IP_RECVIF(lo0), and 1-byte IP_RECVTTL",
          cmsg_rd && r.err == 0 && r.v0 == 5 && (rmsg->flags & 0x20u) == 0 &&
              got_pktinfo && got_dstaddr && got_recvif && got_recvttl);
    trap::net_fd_closed(u);
    close(u);
  }

  // Verify independent SO_REUSEADDR and SO_REUSEPORT tracking on SOCK_DGRAM.
  {
    int ru = static_cast<int>(call(B_socket, {2, SOCK_DGRAM, 0}).v0);
    auto set_so = [&](int opt, int val) {
      *P<int32_t>(kData) = val;
      return call(B_setsockopt, {static_cast<uint64_t>(ru), 0xffff, static_cast<uint64_t>(opt), G(kData), 4}).err == 0;
    };
    auto get_so = [&](int opt) -> int {
      *P<uint32_t>(kLen) = 4;
      *P<int32_t>(kData + 16) = -1;
      auto gr = call(B_getsockopt, {static_cast<uint64_t>(ru), 0xffff, static_cast<uint64_t>(opt), G(kData + 16), G(kLen)});
      return gr.err == 0 ? *P<int32_t>(kData + 16) : -1;
    };
    int host_reuseaddr = 0, host_reuseport = 0;
    socklen_t hl = sizeof(int);
    bool s1 = set_so(0x0004 /*SO_REUSEADDR*/, 1);
    bool s2 = set_so(0x0200 /*SO_REUSEPORT*/, 1);
    bool s3 = set_so(0x0200 /*SO_REUSEPORT*/, 0);
    getsockopt(ru, SOL_SOCKET, SO_REUSEADDR, &host_reuseaddr, &hl);
    hl = sizeof(int);
    getsockopt(ru, SOL_SOCKET, SO_REUSEPORT, &host_reuseport, &hl);
    check("disabling SO_REUSEPORT on SOCK_DGRAM keeps explicitly enabled SO_REUSEADDR",
          ru >= 0 && s1 && s2 && s3 && get_so(0x0004) == 1 && get_so(0x0200) == 0 &&
              host_reuseaddr != 0 && host_reuseport == 0);
    bool s4 = set_so(0x0004 /*SO_REUSEADDR*/, 0);
    hl = sizeof(int);
    getsockopt(ru, SOL_SOCKET, SO_REUSEADDR, &host_reuseaddr, &hl);
    check("disabling SO_REUSEADDR after SO_REUSEPORT clears host SO_REUSEADDR",
          s4 && get_so(0x0004) == 0 && host_reuseaddr == 0);

    // Re-enable SO_REUSEADDR, pass the UDP fd over AF_UNIX via SCM_RIGHTS (no SocketMeta on
    // the received descriptor), and verify SO_REUSEADDR survives getsockopt & SO_REUSEPORT=0.
    bool s5 = set_so(0x0004 /*SO_REUSEADDR*/, 1);
    int sp[2] = {-1, -1};
    bool scm_ok = false;
    if (s5 && socketpair(AF_UNIX, SOCK_DGRAM, 0, sp) == 0) {
      gmem[4096] = 'R';
      *P<iovec>(4128) = {gmem + 4096, 1};
      uint8_t sc[16] = {};
      uint32_t sclen = 16;
      int32_t slevel = 0xffff, stype = 1 /*SCM_RIGHTS*/;
      memcpy(sc + 0, &sclen, 4);
      memcpy(sc + 4, &slevel, 4);
      memcpy(sc + 8, &stype, 4);
      memcpy(sc + 12, &ru, 4);
      memcpy(gmem + 4200, sc, sizeof sc);
      auto* sm = P<DarwinMsghdr>(4300);
      memset(sm, 0, sizeof *sm);
      sm->iov = G(4128);
      sm->count = 1;
      sm->control = G(4200);
      sm->control_len = sizeof sc;
      idroid::trap::pending_receiver = ru;
      auto denied = call(B_sendmsg, {static_cast<uint64_t>(sp[0]), G(4300), 0});
      check("SCM_RIGHTS rejects a pending open receiver", denied.err == 9 && !readable(sp[1], 0));
      idroid::trap::pending_receiver = -1;
      auto rs = call(B_sendmsg, {static_cast<uint64_t>(sp[0]), G(4300), 0});
      if (rs.err == 0 && readable(sp[1], 1000)) {
        gmem[4400] = 0;
        *P<iovec>(4432) = {gmem + 4400, 1};
        memset(gmem + 4500, 0, 64);
        auto* rm = P<DarwinMsghdr>(4800);
        memset(rm, 0, sizeof *rm);
        rm->iov = G(4432);
        rm->count = 1;
        rm->control = G(4500);
        rm->control_len = 64;
        auto rr = call(B_recvmsg, {static_cast<uint64_t>(sp[1]), G(4800), 0});
        if (rr.err == 0 && rm->control_len >= 16) {
          int rx_fd = -1;
          memcpy(&rx_fd, gmem + 4500 + 12, 4);
          if (rx_fd >= 0) {
            *P<uint32_t>(kLen) = 4;
            *P<int32_t>(kData + 16) = -1;
            auto g1 = call(B_getsockopt, {static_cast<uint64_t>(rx_fd), 0xffff, 0x0004, G(kData + 16), G(kLen)});
            int rx_before = (g1.err == 0) ? *P<int32_t>(kData + 16) : -1;
            *P<int32_t>(kData) = 0;
            auto sp0 = call(B_setsockopt, {static_cast<uint64_t>(rx_fd), 0xffff, 0x0200, G(kData), 4});
            *P<uint32_t>(kLen) = 4;
            *P<int32_t>(kData + 16) = -1;
            auto g2 = call(B_getsockopt, {static_cast<uint64_t>(rx_fd), 0xffff, 0x0004, G(kData + 16), G(kLen)});
            int rx_after = (g2.err == 0) ? *P<int32_t>(kData + 16) : -1;
            int rx_host_addr = 0;
            socklen_t rhl = sizeof rx_host_addr;
            getsockopt(rx_fd, SOL_SOCKET, SO_REUSEADDR, &rx_host_addr, &rhl);
            scm_ok = (rx_before == 1 && sp0.err == 0 && rx_after == 1 && rx_host_addr != 0);
            trap::net_fd_closed(rx_fd);
            close(rx_fd);
          }
        }
      }
      close(sp[0]);
      close(sp[1]);
    }
    check("SCM_RIGHTS transfer preserves SOCK_DGRAM SO_REUSEADDR across getsockopt and SO_REUSEPORT=0",
          scm_ok);
    trap::net_fd_closed(ru);
    close(ru);
  }

  // Verify IPv6 combined outbound IPV6_PKTINFO + IPV6_HOPLIMIT + IPV6_TCLASS cmsgs, individual
  // modern vs RFC 2292 receive-option getters, and link-local fe80:: scope mapping on en0 (4).
  {
    auto darwin_in6 = [&](size_t off, uint16_t port_be, const in6_addr& a6, uint32_t scope_id) {
      uint8_t* p = gmem + off;
      memset(p, 0, 28);
      p[0] = 28;
      p[1] = 30;  // Darwin AF_INET6
      memcpy(p + 2, &port_be, 2);
      memcpy(p + 8, &a6, 16);
      memcpy(p + 24, &scope_id, 4);
    };

    int u6 = static_cast<int>(call(B_socket, {30, SOCK_DGRAM, 0}).v0);
    if (u6 >= 0) {
      darwin_in6(kAddr, 0, in6addr_loopback, 0);
      r = call(B_bind, {static_cast<uint64_t>(u6), G(kAddr), 28});
      *P<uint32_t>(kLen) = 28;
      call(B_getsockname, {static_cast<uint64_t>(u6), G(kAddr), G(kLen)});
      check("UDPv6 loopback bind", r.err == 0);

      auto get6 = [&](int opt) -> int {
        *P<uint32_t>(kLen) = 4;
        *P<int32_t>(kData + 32) = -1;
        auto gr = call(B_getsockopt, {static_cast<uint64_t>(u6), IPPROTO_IPV6,
                                      static_cast<uint64_t>(opt), G(kData + 32), G(kLen)});
        return gr.err == 0 ? *P<int32_t>(kData + 32) : -999;
      };
      *P<int32_t>(kData) = 1;
      bool e_pkt = call(B_setsockopt, {static_cast<uint64_t>(u6), IPPROTO_IPV6, 61 /*IPV6_RECVPKTINFO*/, G(kData), 4}).err == 0;
      bool e_hop = call(B_setsockopt, {static_cast<uint64_t>(u6), IPPROTO_IPV6, 37 /*IPV6_RECVHOPLIMIT*/, G(kData), 4}).err == 0;
      bool e_tc = call(B_setsockopt, {static_cast<uint64_t>(u6), IPPROTO_IPV6, 35 /*IPV6_RECVTCLASS*/, G(kData), 4}).err == 0;
      check("IPv6 modern vs RFC 2292 receive-option getters stay distinct",
            e_pkt && e_hop && e_tc && get6(61) == 1 && get6(19) == 0 && get6(37) == 1 && get6(20) == 0);

      // Build combined outbound Darwin control buffer:
      // [0..31]: IPV6_PKTINFO (46, len=32: 12B hdr + 20B in6_pktinfo{::1, ifindex=1})
      // [32..47]: IPV6_HOPLIMIT (47, len=16: 12B hdr + int 42)
      // [48..63]: IPV6_TCLASS (36, len=16: 12B hdr + int 0x28)
      uint8_t c6[64] = {};
      uint32_t l1 = 32, l2 = 16, l3 = 16;
      int32_t lv6 = IPPROTO_IPV6, t_pkt = 46, t_hop = 47, t_tc = 36;
      uint32_t lo_if = 1;
      int32_t hop_v = 42, tc_v = 0x28;
      memcpy(c6 + 0, &l1, 4); memcpy(c6 + 4, &lv6, 4); memcpy(c6 + 8, &t_pkt, 4);
      memcpy(c6 + 12, &in6addr_loopback, 16); memcpy(c6 + 28, &lo_if, 4);
      memcpy(c6 + 32, &l2, 4); memcpy(c6 + 36, &lv6, 4); memcpy(c6 + 40, &t_hop, 4);
      memcpy(c6 + 44, &hop_v, 4);
      memcpy(c6 + 48, &l3, 4); memcpy(c6 + 52, &lv6, 4); memcpy(c6 + 56, &t_tc, 4);
      memcpy(c6 + 60, &tc_v, 4);

      memcpy(gmem + 5000, "v6cmsg", 6);
      *P<iovec>(5032) = {gmem + 5000, 6};
      memcpy(gmem + 5100, c6, sizeof c6);
      auto* smsg6 = P<DarwinMsghdr>(5200);
      memset(smsg6, 0, sizeof *smsg6);
      smsg6->name = G(kAddr);
      smsg6->name_len = 28;
      smsg6->iov = G(5032);
      smsg6->count = 1;
      smsg6->control = G(5100);
      smsg6->control_len = sizeof c6;
      r = call(B_sendmsg, {static_cast<uint64_t>(u6), G(5200), 0});
      check("sendmsg with combined IPV6_PKTINFO + IPV6_HOPLIMIT + IPV6_TCLASS", r.err == 0 && r.v0 == 6);

      memset(gmem + 5300, 0, 16);
      *P<iovec>(5332) = {gmem + 5300, 16};
      memset(gmem + 5400, 0, 256);
      auto* rmsg6 = P<DarwinMsghdr>(5700);
      memset(rmsg6, 0, sizeof *rmsg6);
      rmsg6->iov = G(5332);
      rmsg6->count = 1;
      rmsg6->control = G(5400);
      rmsg6->control_len = 256;
      bool v6_rd = (r.err == 0 && readable(u6, 1000));
      r = v6_rd ? call(B_recvmsg, {static_cast<uint64_t>(u6), G(5700), 0}) : trap::Sys::fail(-1);
      bool got6_pkt = false, got6_hop = false, got6_tc = false, got6_legacy = false;
      if (r.err == 0) {
        for (uint32_t at = 0; at + 12 <= rmsg6->control_len;) {
          uint32_t clen = 0;
          int32_t clevel = 0, ctype = 0;
          memcpy(&clen, gmem + 5400 + at, 4);
          memcpy(&clevel, gmem + 5400 + at + 4, 4);
          memcpy(&ctype, gmem + 5400 + at + 8, 4);
          if (clen < 12 || at + clen > rmsg6->control_len) break;
          const uint8_t* cd = gmem + 5400 + at + 12;
          if (clevel == IPPROTO_IPV6 && ctype == 46 && clen == 32) {
            uint32_t gif = 0;
            memcpy(&gif, cd + 16, 4);
            got6_pkt = (gif == 1 && memcmp(cd, &in6addr_loopback, 16) == 0);
          } else if (clevel == IPPROTO_IPV6 && ctype == 47 && clen == 16) {
            int32_t hv = 0;
            memcpy(&hv, cd, 4);
            got6_hop = (hv == 42);
          } else if (clevel == IPPROTO_IPV6 && ctype == 36 && clen == 16) {
            int32_t tv = 0;
            memcpy(&tv, cd, 4);
            got6_tc = ((tv & 0xfc) == 0x28);
          } else if (clevel == IPPROTO_IPV6 && (ctype == 19 || ctype == 20)) {
            got6_legacy = true;
          }
          at += (clen + 3u) & ~3u;
        }
      }
      check("recvmsg delivers translated IPV6_PKTINFO, IPV6_HOPLIMIT=42, and IPV6_TCLASS=0x28",
            v6_rd && r.err == 0 && r.v0 == 6 && got6_pkt && got6_hop && got6_tc && !got6_legacy);

      // Also verify legacy outbound IPV6_2292HOPLIMIT (20) cmsg is accepted.
      int32_t t_hop2292 = 20, hop2292_v = 19;
      uint8_t c6_legacy[16] = {};
      memcpy(c6_legacy + 0, &l2, 4);
      memcpy(c6_legacy + 4, &lv6, 4);
      memcpy(c6_legacy + 8, &t_hop2292, 4);
      memcpy(c6_legacy + 12, &hop2292_v, 4);
      memcpy(gmem + 5100, c6_legacy, sizeof c6_legacy);
      smsg6->control_len = sizeof c6_legacy;
      auto rl = call(B_sendmsg, {static_cast<uint64_t>(u6), G(5200), 0});
      bool v6_leg_rd = (rl.err == 0 && readable(u6, 1000));
      auto rlr = v6_leg_rd ? call(B_recvmsg, {static_cast<uint64_t>(u6), G(5700), 0}) : trap::Sys::fail(-1);
      check("outbound IPV6_2292HOPLIMIT cmsg accepted", rl.err == 0 && v6_leg_rd && rlr.err == 0);

      trap::net_fd_closed(u6);
      close(u6);
    }

    // Verify en0 (4) <-> host active interface bijection and live link-local fe80:: round-trip when up.
    uint32_t h_en0 = trap::net_guest_ifindex_to_host(4);
    if (h_en0 > 1) {
      uint32_t sec_guest = (h_en0 == 5) ? 6 : 5;
      check("en0 and secondary interface indices round-trip distinctly",
            trap::net_host_ifindex_to_guest(h_en0) == 4 &&
                trap::net_guest_ifindex_to_host(sec_guest) != h_en0 &&
                trap::net_host_ifindex_to_guest(trap::net_guest_ifindex_to_host(sec_guest)) == sec_guest);

      in6_addr ll6{};
      bool have_ll6 = false;
      ifaddrs* ifa = nullptr;
      if (getifaddrs(&ifa) == 0 && ifa) {
        for (ifaddrs* it = ifa; it; it = it->ifa_next) {
          if (!it->ifa_name || !it->ifa_addr || !(it->ifa_flags & IFF_UP) ||
              it->ifa_addr->sa_family != AF_INET6)
            continue;
          if (if_nametoindex(it->ifa_name) != h_en0) continue;
          const auto* sa6 = reinterpret_cast<const sockaddr_in6*>(it->ifa_addr);
          if (sa6->sin6_addr.s6_addr[0] == 0xfe && (sa6->sin6_addr.s6_addr[1] & 0xc0) == 0x80) {
            ll6 = sa6->sin6_addr;
            have_ll6 = true;
            break;
          }
        }
        freeifaddrs(ifa);
      }
      if (have_ll6) {
        int sll = static_cast<int>(call(B_socket, {30, SOCK_DGRAM, 0}).v0);
        darwin_in6(kAddr, 0, ll6, 4 /*guest en0*/);
        auto rb = call(B_bind, {static_cast<uint64_t>(sll), G(kAddr), 28});
        if (rb.err == 0) {
          *P<uint32_t>(kLen) = 28;
          call(B_getsockname, {static_cast<uint64_t>(sll), G(kAddr), G(kLen)});
          uint16_t bound_port = 0;
          uint32_t bound_scope = 0;
          memcpy(&bound_port, gmem + kAddr + 2, 2);
          memcpy(&bound_scope, gmem + kAddr + 24, 4);

          // Send using KAME embedded scope fe80:0004:: with sin6_scope_id == 0.
          in6_addr kame_ll = ll6;
          kame_ll.s6_addr[2] = 0;
          kame_ll.s6_addr[3] = 4;
          darwin_in6(kPeer, bound_port, kame_ll, 0);
          memcpy(gmem + kData, "fe80-en0", 8);
          auto rs = call(B_sendto, {static_cast<uint64_t>(sll), G(kData), 8, 0, G(kPeer), 28});
          bool ok_rd = readable(sll, 1000);
          memset(gmem + kData + 64, 0, 16);
          memset(gmem + kPeer, 0, 28);
          *P<uint32_t>(kLen) = 28;
          auto rrf = ok_rd ? call(B_recvfrom, {static_cast<uint64_t>(sll), G(kData + 64), 16, 0, G(kPeer), G(kLen)})
                           : trap::Sys::fail(-1);
          uint32_t peer_scope = 0;
          memcpy(&peer_scope, gmem + kPeer + 24, 4);
          check("link-local fe80:: on en0 (scope 4 & KAME fe80:0004::) round-trips with scope 4",
                bound_scope == 4 && rs.err == 0 && ok_rd && rrf.err == 0 && rrf.v0 == 8 &&
                    peer_scope == 4 && gmem[kPeer + 10] == 0 && gmem[kPeer + 11] == 0 &&
                    memcmp(gmem + kData + 64, "fe80-en0", 8) == 0);
        }
        trap::net_fd_closed(sll);
        close(sll);
      }
    }
  }

  // Verify unprivileged IPPROTO_ICMP socket, IP_HDRINCL TTL preservation, 20-byte IPv4 header
  // synthesis, odd-length RFC 1071 checksums, dup() shared metadata, >2 KB payload + MSG_TRUNC,
  // and out-of-order traceroute probe matching.
  {
    r = call(B_socket, {2 /*AF_INET*/, SOCK_DGRAM, 1 /*IPPROTO_ICMP*/});
    if (r.err == darwin::EACCES_ || r.err == darwin::EPERM_) {
      printf("ICMPv4 ping socket skipped (disallowed by host ping_group_range)\n");
    } else {
      int icmp_fd = static_cast<int>(r.v0);
      check("socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)", r.err == 0 && icmp_fd >= 0);

      int icmp_dup = dup(icmp_fd);
      trap::necp_duplicated(icmp_fd, icmp_dup);

      *P<int32_t>(kData) = 49;
      check("set ICMP socket default IP_TTL=49",
            call(B_setsockopt, {static_cast<uint64_t>(icmp_fd), IPPROTO_IP, 4 /*IP_TTL*/, G(kData), 4}).err == 0);
      *P<int32_t>(kData) = 1;
      r = call(B_setsockopt, {static_cast<uint64_t>(icmp_fd), IPPROTO_IP, 2 /*IP_HDRINCL*/, G(kData), 4});
      *P<uint32_t>(kLen) = 4;
      auto r2 = call(B_getsockopt, {static_cast<uint64_t>(icmp_dup), IPPROTO_IP, 2 /*IP_HDRINCL*/, G(kData + 16), G(kLen)});
      check("IP_HDRINCL round trip shared across dup()",
            r.err == 0 && r2.err == 0 && *P<int32_t>(kData + 16) == 1);

      // Odd-length payload (13 bytes -> 21B ICMP -> 41B IPv4) with header TTL=7 != socket TTL 49.
      uint8_t pkt[41] = {};
      pkt[0] = 0x45;
      uint16_t tot_be = htons(sizeof pkt);
      memcpy(pkt + 2, &tot_be, 2);
      pkt[8] = 7;  // per-probe TTL != 49
      pkt[9] = IPPROTO_ICMP;
      uint32_t lo = htonl(INADDR_LOOPBACK);
      memcpy(pkt + 12, &lo, 4);
      memcpy(pkt + 16, &lo, 4);
      const uint8_t echo_odd[21] = {
          8 /*ICMP_ECHO*/, 0, 0, 0, 0x42, 0x99 /*id*/, 0x00, 0x07 /*seq*/,
          'P', 'I', 'N', 'G', '-', 'O', 'D', 'D', '-', 'D', 'A', 'T', '!'};
      memcpy(pkt + 20, echo_odd, sizeof echo_odd);
      memcpy(gmem + kData, pkt, sizeof pkt);
      darwin_in(kAddr, 0, lo);
      r = call(B_sendto, {static_cast<uint64_t>(icmp_fd), G(kData), sizeof pkt, 0, G(kAddr), 16});
      *P<uint32_t>(kLen) = 4;
      auto r_ttl = call(B_getsockopt, {static_cast<uint64_t>(icmp_fd), IPPROTO_IP, 4 /*IP_TTL*/, G(kData + 64), G(kLen)});
      check("ICMP IP_HDRINCL sendto(127.0.0.1) preserves socket IP_TTL=49",
            r.err == 0 && r.v0 == sizeof pkt && r_ttl.err == 0 && *P<int32_t>(kData + 64) == 49);

      bool got_reply = readable(icmp_dup, 2000);
      check("ICMPv4 loopback reply readable within timeout", got_reply);
      if (got_reply) {
        memset(gmem + kData, 0, 128);
        *P<uint32_t>(kLen) = 16;
        r = call(B_recvfrom, {static_cast<uint64_t>(icmp_dup), G(kData), 128, 0, G(kPeer), G(kLen)});
        const uint8_t* rp = gmem + kData;
        uint16_t r_tot = 0;
        memcpy(&r_tot, rp + 2, 2);
        check("ICMP echo reply across dup() has valid IPv4+ICMP checksums and guest ID 0x4299",
              r.err == 0 && r.v0 == sizeof pkt && rp[0] == 0x45 && ntohs(r_tot) == sizeof pkt &&
                  rp[9] == IPPROTO_ICMP && test_csum16(rp, 20) == 0 &&
                  test_csum16(rp + 20, sizeof echo_odd) == 0 &&
                  rp[20] == 0 /*ICMP_ECHOREPLY*/ && rp[24] == 0x42 && rp[25] == 0x99 &&
                  memcmp(rp + 28, echo_odd + 8, 13) == 0);
      }

      // Disable IP_HDRINCL via dup alias, send a 3001-byte odd payload with new ID 0x7711, and
      // verify MSG_TRUNC on small MSG_PEEK recvmsg followed by full 3029-byte receive on original fd.
      *P<int32_t>(kData) = 0;
      call(B_setsockopt, {static_cast<uint64_t>(icmp_dup), IPPROTO_IP, 2 /*IP_HDRINCL*/, G(kData), 4});
      constexpr size_t kBigIcmp = 8 + 3001;
      uint8_t* big_tx = gmem + 16384;
      memset(big_tx, 0, kBigIcmp);
      big_tx[0] = 8;
      big_tx[4] = 0x77;
      big_tx[5] = 0x11;
      big_tx[6] = 0x00;
      big_tx[7] = 0x22;
      for (size_t i = 0; i < 3001; ++i) big_tx[8 + i] = static_cast<uint8_t>((i * 37 + 11) & 0xff);
      r = call(B_sendto, {static_cast<uint64_t>(icmp_dup), G(16384), kBigIcmp, 0, G(kAddr), 16});
      bool big_rd = readable(icmp_fd, 2000);
      check("large 3001-byte ICMP echo sent and readable", r.err == 0 && r.v0 == kBigIcmp && big_rd);
      if (big_rd) {
        *P<iovec>(24576) = {gmem + 25000, 128};
        auto* pmsg = P<DarwinMsghdr>(24640);
        memset(pmsg, 0, sizeof *pmsg);
        pmsg->iov = G(24576);
        pmsg->count = 1;
        auto rp = call(B_recvmsg, {static_cast<uint64_t>(icmp_fd), G(24640), 0x2 /*MSG_PEEK*/});
        check("oversized ICMP reply sets Darwin MSG_TRUNC (0x10) on short buffer",
              rp.err == 0 && rp.v0 == 128 && (pmsg->flags & 0x10u) != 0);

        memset(gmem + 26000, 0, 4096);
        *P<iovec>(24576) = {gmem + 26000, 4096};
        memset(pmsg, 0, sizeof *pmsg);
        pmsg->iov = G(24576);
        pmsg->count = 1;
        auto rf = call(B_recvmsg, {static_cast<uint64_t>(icmp_fd), G(24640), 0});
        const uint8_t* br = gmem + 26000;
        uint16_t b_tot = 0;
        memcpy(&b_tot, br + 2, 2);
        check("full 3029-byte ICMP reply received intact with valid checksums and ID 0x7711",
              rf.err == 0 && rf.v0 == 20 + kBigIcmp && (pmsg->flags & 0x10u) == 0 &&
                  ntohs(b_tot) == 20 + kBigIcmp && test_csum16(br, 20) == 0 &&
                  test_csum16(br + 20, kBigIcmp) == 0 &&
                  br[24] == 0x77 && br[25] == 0x11 &&
                  memcmp(br + 28, big_tx + 8, 3001) == 0);
      }

      // Send two pipelined ICMPv4 Echo Requests with distinct guest IDs before receiving either,
      // then verify each reply restores its own guest identifier and valid checksum.
      {
        const uint8_t p1[12] = {8, 0, 0, 0, 0x11, 0x22, 0x00, 0xa1, 'A', 'A', 'A', '1'};
        const uint8_t p2[12] = {8, 0, 0, 0, 0x33, 0x44, 0x00, 0xa2, 'B', 'B', 'B', '2'};
        memcpy(gmem + kData, p1, sizeof p1);
        auto rs1 = call(B_sendto, {static_cast<uint64_t>(icmp_fd), G(kData), sizeof p1, 0, G(kAddr), 16});
        memcpy(gmem + kData + 32, p2, sizeof p2);
        auto rs2 = call(B_sendto, {static_cast<uint64_t>(icmp_dup), G(kData + 32), sizeof p2, 0, G(kAddr), 16});
        bool got1 = false, got2 = false;
        for (int k = 0; k < 2 && rs1.err == 0 && rs2.err == 0 && readable(icmp_fd, 2000); ++k) {
          memset(gmem + kData + 64, 0, 64);
          auto rr = call(B_recvfrom, {static_cast<uint64_t>(icmp_fd), G(kData + 64), 64, 0, 0, 0});
          const uint8_t* rp = gmem + kData + 64;
          if (rr.err == 0 && rr.v0 == 32 && test_csum16(rp, 20) == 0 &&
              test_csum16(rp + 20, 12) == 0 && rp[20] == 0) {
            uint16_t rid = 0, rseq = 0;
            memcpy(&rid, rp + 24, 2);
            memcpy(&rseq, rp + 26, 2);
            if (rseq == htons(0x00a1) && rid == htons(0x1122)) got1 = true;
            if (rseq == htons(0x00a2) && rid == htons(0x3344)) got2 = true;
          }
        }
        check("pipelined ICMPv4 Echo Replies restore distinct guest IDs 0x1122 and 0x3344",
              rs1.err == 0 && rs2.err == 0 && got1 && got2);
      }

      // Verify sendmsg with an outbound IP_TTL cmsg (13 != socket default 49) records TTL=13.
      {
        const uint8_t cmsg_req[12] = {8, 0, 0, 0, 0x55, 0x66, 0x00, 0xc3, 'C', 'T', 'T', 'L'};
        memcpy(gmem + 4096, cmsg_req, sizeof cmsg_req);
        *P<iovec>(4128) = {gmem + 4096, sizeof cmsg_req};
        uint8_t tc[16] = {};
        uint32_t tclen = 16;
        int32_t tlevel = IPPROTO_IP, ttype = 4 /*Darwin IP_TTL*/, tval = 13;
        memcpy(tc + 0, &tclen, 4);
        memcpy(tc + 4, &tlevel, 4);
        memcpy(tc + 8, &ttype, 4);
        memcpy(tc + 12, &tval, 4);
        memcpy(gmem + 4200, tc, sizeof tc);
        auto* sm = P<DarwinMsghdr>(4300);
        memset(sm, 0, sizeof *sm);
        sm->name = G(kAddr);
        sm->name_len = 16;
        sm->iov = G(4128);
        sm->count = 1;
        sm->control = G(4200);
        sm->control_len = sizeof tc;
        auto rs = call(B_sendmsg, {static_cast<uint64_t>(icmp_fd), G(4300), 0});
        // Linux ping_err quote: 8-byte Echo header (with kernel-rewritten id) + 4B payload.
        const uint8_t q_cmsg[12] = {8, 0, 0, 0, 0xbe, 0xef, 0x00, 0xc3, 'C', 'T', 'T', 'L'};
        uint8_t epkt[64] = {};
        bool etrunc = false;
        ssize_t en = trap::icmp_format_errqueue_packet(
            icmp_fd, 11, 0, htonl(0x0a0000fd), lo, q_cmsg, sizeof q_cmsg, false,
            epkt, sizeof epkt, &etrunc);
        check("ICMP sendmsg outbound IP_TTL cmsg overrides socket default TTL in probe ring",
              rs.err == 0 && en == 56 && !etrunc && epkt[28 + 8] == 13 &&
                  epkt[52] == 0x55 && epkt[53] == 0x66 && epkt[54] == 0x00 && epkt[55] == 0xc3);
        if (readable(icmp_fd, 500)) {
          call(B_recvfrom, {static_cast<uint64_t>(icmp_fd), G(kData), 128, 0, 0, 0});
        }
      }

      // Send 3 outstanding IP_HDRINCL traceroute probes with distinct TTLs (1, 2, 3), sequences,
      // and payloads, then match synthesized Time Exceeded packets out of order (2, 1, 3) using
      // Linux ping_err-shaped quotes (8B Echo header + payload for 0/1, 8B header-only for 2).
      *P<int32_t>(kData) = 1;
      call(B_setsockopt, {static_cast<uint64_t>(icmp_fd), IPPROTO_IP, 2 /*IP_HDRINCL*/, G(kData), 4});
      const char* tags[3] = {"PROBE-01", "PROBE-02", "PROBE-03"};
      const uint8_t ttls[3] = {1, 2, 3};
      const uint16_t seqs[3] = {htons(0x0101), htons(0x0102), htons(0x0103)};
      for (int i = 0; i < 3; ++i) {
        uint8_t tp[36] = {};
        tp[0] = 0x45;
        uint16_t tl = htons(sizeof tp);
        memcpy(tp + 2, &tl, 2);
        tp[8] = ttls[i];
        tp[9] = IPPROTO_ICMP;
        memcpy(tp + 12, &lo, 4);
        memcpy(tp + 16, &lo, 4);
        tp[20] = 8;
        tp[24] = 0x33;
        tp[25] = 0x44;
        memcpy(tp + 26, &seqs[i], 2);
        memcpy(tp + 28, tags[i], 8);
        memcpy(gmem + kData, tp, sizeof tp);
        call(B_sendto, {static_cast<uint64_t>(icmp_fd), G(kData), sizeof tp, 0, G(kAddr), 16});
      }
      const int order[3] = {1, 0, 2};
      bool ooo_ok = true;
      uint32_t router_ip = htonl(0x0a0000fe);
      for (int idx : order) {
        uint8_t q[16] = {8, 0, 0, 0, 0xbe, 0xef, 0, 0};
        memcpy(q + 6, &seqs[idx], 2);
        memcpy(q + 8, tags[idx], 8);
        const size_t qlen = (idx == 2) ? 8 : 16;  // exercise both header+payload and header-only quotes
        uint8_t epkt[64] = {};
        bool etrunc = false;
        ssize_t en = trap::icmp_format_errqueue_packet(
            icmp_fd, 11 /*ICMP_TIME_EXCEEDED*/, 0, router_ip, lo,
            q, qlen, false, epkt, sizeof epkt, &etrunc);
        uint16_t qid = 0, qseq = 0;
        memcpy(&qid, epkt + 52, 2);
        memcpy(&qseq, epkt + 54, 2);
        if (en != 56 || etrunc || test_csum16(epkt, 20) != 0 || test_csum16(epkt + 20, 36) != 0 ||
            test_csum16(epkt + 28, 20) != 0 || test_csum16(epkt + 48, 8) != 0 ||
            epkt[20] != 11 || epkt[28 + 8] != ttls[idx] || qid != htons(0x3344) || qseq != seqs[idx]) {
          ooo_ok = false;
        }
      }
      check("out-of-order traceroute Time Exceeded replies match Linux quoted ICMP headers", ooo_ok);
      for (int i = 0; i < 3 && readable(icmp_fd, 200); ++i) {
        call(B_recvfrom, {static_cast<uint64_t>(icmp_fd), G(kData), 128, 0, 0, 0});
      }

      trap::net_fd_closed(icmp_dup);
      close(icmp_dup);
      trap::net_fd_closed(icmp_fd);
      close(icmp_fd);
    }
  }

  // Verify unprivileged ICMPv6 (AF_INET6, IPPROTO_ICMPV6) ::1 round-trip across dup(), guest
  // echo ID restoration across split iovecs, and RFC 4443 IPv6 pseudo-header checksum validity.
  {
    r = call(B_socket, {30 /*Darwin AF_INET6*/, SOCK_DGRAM, IPPROTO_ICMPV6});
    if (r.err == darwin::EACCES_ || r.err == darwin::EPERM_ || r.err == darwin::EAFNOSUPPORT_) {
      printf("ICMPv6 ping socket skipped (disallowed or unavailable on host)\n");
    } else {
      int icmp6_fd = static_cast<int>(r.v0);
      check("socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6)", r.err == 0 && icmp6_fd >= 0);
      int icmp6_dup = dup(icmp6_fd);
      trap::necp_duplicated(icmp6_fd, icmp6_dup);

      uint8_t dst6[28] = {};
      dst6[0] = 28;
      dst6[1] = 30;
      memcpy(dst6 + 8, &in6addr_loopback, 16);
      memcpy(gmem + kAddr, dst6, sizeof dst6);

      // Odd-length 19-byte ICMPv6 Echo Request (type=128, code=0, id=0x5a3c, seq=0x0012 + 11B data).
      const uint8_t req6[19] = {
          128 /*ICMP6_ECHO_REQUEST*/, 0, 0, 0, 0x5a, 0x3c, 0x00, 0x12,
          'I', 'C', 'M', 'P', 'v', '6', '-', 'O', 'D', 'D', '!'};
      memcpy(gmem + kData, req6, sizeof req6);
      r = call(B_sendto, {static_cast<uint64_t>(icmp6_fd), G(kData), sizeof req6, 0, G(kAddr), 28});
      bool rd6 = readable(icmp6_dup, 2000);
      check("ICMPv6 ::1 Echo Request sent and reply readable", r.err == 0 && r.v0 == sizeof req6 && rd6);
      if (rd6) {
        memset(gmem + 6000, 0, 64);
        // Split across 2 iovecs (4B + 32B) to exercise scatter-gather header fixup.
        *P<iovec>(6100) = {gmem + 6000, 4};
        *P<iovec>(6100 + sizeof(iovec)) = {gmem + 6004, 32};
        auto* rm6 = P<DarwinMsghdr>(6200);
        memset(rm6, 0, sizeof *rm6);
        rm6->iov = G(6100);
        rm6->count = 2;
        auto rr6 = call(B_recvmsg, {static_cast<uint64_t>(icmp6_dup), G(6200), 0});

        // Build RFC 4443 IPv6 pseudo-header (src=::1, dst=::1, len=19, nxt=58) + 19B ICMPv6 reply.
        uint8_t pseudo[40 + sizeof req6] = {};
        memcpy(pseudo + 0, &in6addr_loopback, 16);
        memcpy(pseudo + 16, &in6addr_loopback, 16);
        uint32_t plen_be = htonl(sizeof req6);
        memcpy(pseudo + 32, &plen_be, 4);
        pseudo[39] = IPPROTO_ICMPV6;
        memcpy(pseudo + 40, gmem + 6000, sizeof req6);

        check("ICMPv6 Echo Reply across dup() restores guest ID 0x5a3c with valid RFC 4443 checksum",
              rr6.err == 0 && rr6.v0 == sizeof req6 &&
                  gmem[6000] == 129 /*ICMP6_ECHO_REPLY*/ &&
                  gmem[6004] == 0x5a && gmem[6005] == 0x3c &&
                  gmem[6006] == 0x00 && gmem[6007] == 0x12 &&
                  memcmp(gmem + 6008, req6 + 8, 11) == 0 &&
                  test_csum16(pseudo, sizeof pseudo) == 0);
      }

      // Send two pipelined ICMPv6 Echo Requests with distinct guest IDs before receiving either,
      // exercising MSG_PEEK followed by normal recvfrom to confirm per-reply ID restoration.
      {
        const uint8_t r6a[12] = {128, 0, 0, 0, 0x11, 0x22, 0x00, 0xb1, 'V', '6', 'A', '1'};
        const uint8_t r6b[12] = {128, 0, 0, 0, 0x33, 0x44, 0x00, 0xb2, 'V', '6', 'B', '2'};
        memcpy(gmem + kData, r6a, sizeof r6a);
        auto s6a = call(B_sendto, {static_cast<uint64_t>(icmp6_fd), G(kData), sizeof r6a, 0, G(kAddr), 28});
        memcpy(gmem + kData + 32, r6b, sizeof r6b);
        auto s6b = call(B_sendto, {static_cast<uint64_t>(icmp6_dup), G(kData + 32), sizeof r6b, 0, G(kAddr), 28});
        bool got6a = false, got6b = false, peek6_ok = false;
        if (s6a.err == 0 && s6b.err == 0 && readable(icmp6_fd, 2000)) {
          memset(gmem + 6400, 0, 32);
          auto pk = call(B_recvfrom, {static_cast<uint64_t>(icmp6_fd), G(6400), 32, 0x2 /*MSG_PEEK*/, 0, 0});
          peek6_ok = (pk.err == 0 && pk.v0 == 12 && gmem[6400] == 129);
        }
        for (int k = 0; k < 2 && s6a.err == 0 && s6b.err == 0 && readable(icmp6_fd, 2000); ++k) {
          memset(gmem + 6400, 0, 32);
          auto rr = call(B_recvfrom, {static_cast<uint64_t>(icmp6_fd), G(6400), 32, 0, 0, 0});
          if (rr.err == 0 && rr.v0 == 12 && gmem[6400] == 129) {
            uint8_t pseudo2[40 + 12] = {};
            memcpy(pseudo2 + 0, &in6addr_loopback, 16);
            memcpy(pseudo2 + 16, &in6addr_loopback, 16);
            uint32_t pl2 = htonl(12);
            memcpy(pseudo2 + 32, &pl2, 4);
            pseudo2[39] = IPPROTO_ICMPV6;
            memcpy(pseudo2 + 40, gmem + 6400, 12);
            if (test_csum16(pseudo2, sizeof pseudo2) == 0) {
              uint16_t rid = 0, rseq = 0;
              memcpy(&rid, gmem + 6404, 2);
              memcpy(&rseq, gmem + 6406, 2);
              if (rseq == htons(0x00b1) && rid == htons(0x1122)) got6a = true;
              if (rseq == htons(0x00b2) && rid == htons(0x3344)) got6b = true;
            }
          }
        }
        check("pipelined ICMPv6 Echo Replies restore distinct guest IDs across MSG_PEEK and recvfrom",
              s6a.err == 0 && s6b.err == 0 && peek6_ok && got6a && got6b);
      }

      trap::net_fd_closed(icmp6_dup);
      close(icmp6_dup);
      trap::net_fd_closed(icmp6_fd);
      close(icmp6_fd);
    }
  }

  // Verify net.idroid.dns4 extracts non-loopback IPv4 servers only while a live
  // panel publisher holds network-dns.lock and network-v4 matches the active source,
  // respects empty Private DNS, and invalidates NECP clients if the publisher exits.
  {
    const char* tmp_base = getenv("TMPDIR");
    if (!tmp_base || !*tmp_base) tmp_base = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
    std::string home_dir = std::string(tmp_base) + "/idroid-dns4-test-" + std::to_string(getpid());
    std::string root_dir = home_dir + "/root";
    mkdir(home_dir.c_str(), 0700);
    mkdir(root_dir.c_str(), 0700);
    std::string saved_root = test_root;
    uint32_t saved_route = route_addr;
    test_root = root_dir;

    std::string dns_file = home_dir + "/network-dns";
    std::string v4_file = home_dir + "/network-v4";
    std::string lock_file = home_dir + "/network-dns.lock";
    const uint32_t active_src = htonl(0x0a000001u);
    route_addr = active_src;
    if (FILE* f = fopen(v4_file.c_str(), "wb")) {
      uint32_t rec[4] = {active_src, htonl(0xffffff00u), htonl(0x0a0000feu), htonl(1u)};
      fwrite(rec, sizeof rec, 1, f);
      fclose(f);
    }
    if (FILE* f = fopen(dns_file.c_str(), "w")) {
      fputs("2409:8050:2000:4000::1\n127.0.0.1\n198.18.0.2\n198.18.0.2\n36.158.169.100\n", f);
      fclose(f);
    }

    *P<uint64_t>(kLen) = 16;
    memset(gmem + kData, 0, 16);
    uint64_t args[6] = {0, 0, G(kData), G(kLen), 0, 0};
    trap::Sys dr = trap::dns4(args);
    check("dns4 ignores stale network-dns without a live publisher lock",
          dr.err == 0 && *P<uint64_t>(kLen) == 0);

    // Spawn a child holding F_WRLCK on network-dns.lock to emulate a live NetworkLink.
    int ready_pipe[2] = {-1, -1};
    int stop_pipe[2] = {-1, -1};
    pid_t pub_pid = -1;
    if (pipe(ready_pipe) == 0 && pipe(stop_pipe) == 0) {
      pub_pid = fork();
      if (pub_pid == 0) {
        close(ready_pipe[0]);
        close(stop_pipe[1]);
        int lfd = open(lock_file.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0600);
        struct flock fl{};
        fl.l_type = F_WRLCK;
        fl.l_whence = SEEK_SET;
        fl.l_start = 0;
        fl.l_len = 0;
        char ok = (lfd >= 0 && fcntl(lfd, F_SETLK, &fl) == 0) ? 1 : 0;
        (void)write(ready_pipe[1], &ok, 1);
        close(ready_pipe[1]);
        char dummy = 0;
        (void)read(stop_pipe[0], &dummy, 1);
        close(stop_pipe[0]);
        if (lfd >= 0) close(lfd);
        _exit(0);
      }
      close(ready_pipe[1]);
      close(stop_pipe[0]);
      char ok = 0;
      check("dns4 mock publisher acquired lock",
            pub_pid > 0 && read(ready_pipe[0], &ok, 1) == 1 && ok == 1);
      close(ready_pipe[0]);
    }

    *P<uint64_t>(kLen) = 16;
    memset(gmem + kData, 0, 16);
    dr = trap::dns4(args);
    in_addr want1{}, want2{};
    inet_pton(AF_INET, "198.18.0.2", &want1);
    inet_pton(AF_INET, "36.158.169.100", &want2);
    check("dns4 filters IPv6/loopback and deduplicates IPv4",
          dr.err == 0 && *P<uint64_t>(kLen) == 8 &&
          *P<uint32_t>(kData) == want1.s_addr && *P<uint32_t>(kData + 4) == want2.s_addr);

    // Handover before NetworkLink runs: active source switched to a new IPv4 not in
    // network-v4, so the previous network's DNS must not be served.
    route_addr = htonl(0x0a000002u);
    *P<uint64_t>(kLen) = 16;
    dr = trap::dns4(args);
    check("dns4 rejects stale resolvers during handover when active source misses network-v4",
          dr.err == 0 && *P<uint64_t>(kLen) == 0);

    // Stacked 464XLAT CLAT links publish an empty network-v4 and use RFC 7335
    // 192.0.0.0/29 as the IPv4 source; non-CLAT sources with empty network-v4
    // (e.g. handover from CLAT to Wi-Fi) must still be rejected.
    if (FILE* f = fopen(v4_file.c_str(), "wb")) fclose(f);
    *P<uint64_t>(kLen) = 16;
    dr = trap::dns4(args);
    check("dns4 rejects non-CLAT handover source when network-v4 is empty",
          dr.err == 0 && *P<uint64_t>(kLen) == 0);

    route_addr = htonl(0xc0000004u);  // 192.0.0.4 (RFC 7335 CLAT)
    *P<uint64_t>(kLen) = 16;
    dr = trap::dns4(args);
    check("dns4 serves live-published resolvers on stacked 464XLAT CLAT (192.0.0.0/29)",
          dr.err == 0 && *P<uint64_t>(kLen) == 8 &&
          *P<uint32_t>(kData) == want1.s_addr && *P<uint32_t>(kData + 4) == want2.s_addr);

    if (FILE* f = fopen(v4_file.c_str(), "wb")) {
      uint32_t rec[4] = {active_src, htonl(0xffffff00u), htonl(0x0a0000feu), htonl(1u)};
      fwrite(rec, sizeof rec, 1, f);
      fclose(f);
    }
    route_addr = active_src;

    // Size-only query (oldp == 0) and short-buffer ENOMEM truncation check.
    *P<uint64_t>(kLen) = 0;
    uint64_t size_args[6] = {0, 0, 0, G(kLen), 0, 0};
    dr = trap::dns4(size_args);
    check("dns4 oldp==NULL reports required byte size", dr.err == 0 && *P<uint64_t>(kLen) == 8);

    *P<uint64_t>(kLen) = 4;
    memset(gmem + kData, 0, 16);
    dr = trap::dns4(args);
    check("dns4 short buffer returns ENOMEM with partial prefix and full length",
          dr.err == darwin::ENOMEM_ && *P<uint64_t>(kLen) == 8 &&
          *P<uint32_t>(kData) == want1.s_addr && *P<uint32_t>(kData + 4) == 0);

    if (FILE* f = fopen(dns_file.c_str(), "w")) fclose(f);  // empty: Private DNS active
    *P<uint64_t>(kLen) = 16;
    dr = trap::dns4(args);
    check("dns4 returns 0 bytes when network-dns is empty (Private DNS)",
          dr.err == 0 && *P<uint64_t>(kLen) == 0);

    // Restore published resolvers while publisher is still live, prime an NECP client,
    // then terminate the publisher to simulate Android panel exit with a surviving guest.
    if (FILE* f = fopen(dns_file.c_str(), "w")) {
      fputs("198.18.0.2\n36.158.169.100\n", f);
      fclose(f);
    }
    if (FILE* f = fopen(v4_file.c_str(), "wb")) {
      uint32_t rec[4] = {active_src, htonl(0xffffff00u), htonl(0x0a0000feu), htonl(0x076du)};
      fwrite(rec, sizeof rec, 1, f);
      fclose(f);
    }
    const auto live_route = trap::network_route();
    check("live publisher supplies matching metered cellular metadata",
          live_route.addr == active_src && live_route.published && live_route.expensive() &&
          live_route.functional_type() == 5 && live_route.routed());
    auto necp_fd_res = call(B_necp_open, {});
    int nfd = static_cast<int>(necp_fd_res.v0);
    const uint8_t nparams[] = {250, 4, 0, 0, 0, 0, 0, 0, 0};
    memcpy(gmem + kData, nparams, sizeof nparams);
    bool nadded = !necp_fd_res.err &&
                  !call(B_necp_client_action, {uint64_t(nfd), 1, G(kAddr), 16, G(kData), 9}).err;
    memset(gmem + kPeer, 0, 16);
    auto ndrained = call(B_necp_client_action, {uint64_t(nfd), 16, G(kPeer), 16, G(2048), 256});
    check("dns4 NECP client primed before publisher exit",
          nadded && !ndrained.err && !readable(nfd));

    if (stop_pipe[1] >= 0) close(stop_pipe[1]);
    if (pub_pid > 0) {
      int st = 0;
      waitpid(pub_pid, &st, 0);
    }
    trap::necp_route_tick();
    *P<uint64_t>(kLen) = 16;
    dr = trap::dns4(args);
    check("dns4 clears stale resolvers and wakes NECP when publisher exits",
          dr.err == 0 && *P<uint64_t>(kLen) == 0 && readable(nfd));
    const auto stale_route = trap::network_route();
    check("publisher exit keeps live reachability but discards matching metered metadata",
          stale_route.addr == active_src && stale_route.routed() && !stale_route.published &&
          !stale_route.flags && !stale_route.expensive() && stale_route.functional_type() == 0);
    *P<uint32_t>(kPeer) = 4;
    auto info = call(B_necp_client_action, {uint64_t(nfd), 9, G(kPeer), 4, G(2048), 48});
    check("publisher exit resets NECP transport and cost without losing the live route",
          !info.err && *P<uint32_t>(2048 + 32) == 0 && *P<uint32_t>(2048 + 40) == 0x1400);
    trap::net_fd_closed(nfd);
    close(nfd);

    route_addr = saved_route;
    test_root = saved_root;
    unlink(lock_file.c_str());
    unlink(v4_file.c_str());
    unlink(dns_file.c_str());
    rmdir(root_dir.c_str());
    rmdir(home_dir.c_str());

    // Verify resolve4 short-circuits numeric 127.0.0.1 and query_dnsproxyd_stream drains
    // fragmented ai_canonname CNAME payloads and interleaved AF_INET6 records cleanly.
    constexpr char kLit[] = "127.0.0.1.";
    memcpy(gmem + kPeer, kLit, sizeof(kLit) - 1);
    *P<size_t>(kLen) = 16;
    memset(gmem + kData, 0, 16);
    uint64_t rargs[6] = {0, 0, G(kData), G(kLen), G(kPeer), sizeof(kLit) - 1};
    trap::Sys rr = trap::resolve4(rargs);
    check("resolve4 short-circuits numeric 127.0.0.1.",
          rr.err == 0 && *P<size_t>(kLen) == 4 && *P<uint32_t>(kData) == htonl(INADDR_LOOPBACK));

    int dpair[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, dpair) == 0) {
      uint8_t wire[512] = {};
      size_t wlen = 0;
      auto append_bytes = [&](const void* p, size_t n) {
        memcpy(wire + wlen, p, n);
        wlen += n;
      };
      auto append_be32 = [&](uint32_t v) {
        uint32_t be = htonl(v);
        append_bytes(&be, 4);
      };
      append_bytes("222", 4);  // "222\0"
      // Record 1: AF_INET6 with non-empty ai_canonname (must be skipped without breaking stream)
      sockaddr_in6 sa6{};
      sa6.sin6_family = AF_INET6;
      inet_pton(AF_INET6, "2001:db8::53", &sa6.sin6_addr);
      const char cname1[] = "music.163.com.lxdns.com";
      append_be32(1);
      append_be32(0); append_be32(AF_INET6); append_be32(SOCK_STREAM); append_be32(IPPROTO_TCP);
      append_be32(sizeof sa6);
      append_bytes(&sa6, sizeof sa6);
      append_be32(sizeof cname1);
      append_bytes(cname1, sizeof cname1);
      // Record 2: AF_INET #1 with non-empty ai_canonname
      sockaddr_in sa4_1{};
      sa4_1.sin_family = AF_INET;
      inet_pton(AF_INET, "59.111.160.195", &sa4_1.sin_addr);
      const char cname2[] = "m1.music.126.net";
      append_be32(1);
      append_be32(0); append_be32(AF_INET); append_be32(SOCK_STREAM); append_be32(IPPROTO_TCP);
      append_be32(sizeof sa4_1);
      append_bytes(&sa4_1, sizeof sa4_1);
      append_be32(sizeof cname2);
      append_bytes(cname2, sizeof cname2);
      // Record 3: AF_INET #2 with empty ai_canonname (canon_len == 0)
      sockaddr_in sa4_2{};
      sa4_2.sin_family = AF_INET;
      inet_pton(AF_INET, "59.111.160.197", &sa4_2.sin_addr);
      append_be32(1);
      append_be32(0); append_be32(AF_INET); append_be32(SOCK_STREAM); append_be32(IPPROTO_TCP);
      append_be32(sizeof sa4_2);
      append_bytes(&sa4_2, sizeof sa4_2);
      append_be32(0);
      // Sentinel: present == 0
      append_be32(0);

      pid_t srv = fork();
      if (srv == 0) {
        close(dpair[0]);
        char qbuf[256];
        (void)recv(dpair[1], qbuf, sizeof qbuf, 0);
        // Feed response in 5-byte fragments to exercise recv_exact / discard_exact partial reads.
        for (size_t pos = 0; pos < wlen; pos += 5) {
          size_t chunk = std::min<size_t>(5, wlen - pos);
          if (send(dpair[1], wire + pos, chunk, MSG_NOSIGNAL) <= 0) break;
        }
        close(dpair[1]);
        _exit(0);
      }
      close(dpair[1]);
      uint8_t out_ips[16] = {};
      size_t out_bytes = 0;
      bool qok = trap::query_dnsproxyd_stream(dpair[0], "interface.music.163.com", 23,
                                              out_ips, sizeof out_ips, &out_bytes);
      close(dpair[0]);
      int st = 0;
      if (srv > 0) waitpid(srv, &st, 0);
      check("dnsproxyd parser drains CNAME + AF_INET6 + fragmented stream",
            qok && out_bytes == 8 &&
            memcmp(out_ips, &sa4_1.sin_addr, 4) == 0 &&
            memcmp(out_ips + 4, &sa4_2.sin_addr, 4) == 0);
    }

    // Verify global IPv6 reachability probe never masks EBADF, ENOTSOCK, or EAFNOSUPPORT.
    memset(gmem + kAddr, 0, 28);
    gmem[kAddr] = 28;
    gmem[kAddr + 1] = 30;  // Darwin AF_INET6
    *P<uint16_t>(kAddr + 2) = htons(443);
    inet_pton(AF_INET6, "2001:db8::1", gmem + kAddr + 8);
    check("connect global IPv6 on bad fd preserves EBADF",
          call(B_connect, {99999, G(kAddr), 28}).err == darwin::EBADF_);
    int null_fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
    if (null_fd >= 0) {
      check("connect global IPv6 on regular file preserves ENOTSOCK",
            call(B_connect, {static_cast<uint64_t>(null_fd), G(kAddr), 28}).err == darwin::err(ENOTSOCK));
      close(null_fd);
    }
    trap::Sys v4s = call(B_socket, {2, SOCK_DGRAM, 0});
    if (!v4s.err) {
      check("connect global IPv6 on AF_INET socket preserves EAFNOSUPPORT",
            call(B_connect, {v4s.v0, G(kAddr), 28}).err == darwin::EAFNOSUPPORT_);
      close(static_cast<int>(v4s.v0));
    }

    // Verify resolve4 releases constrained workqueue concurrency via BlockingGuard.
    // Use a private temporary root with an empty network-dns file so resolve4_linux_dns
    // never queries /etc/resolv.conf on hosts without dnsproxyd.
    {
      const char* tmp = getenv("TMPDIR");
      if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
      char dns_tmp[4096];
      snprintf(dns_tmp, sizeof dns_tmp, "%s/socktest_bg_XXXXXX", tmp);
      if (!mkdtemp(dns_tmp)) {
        check("BlockingGuard temporary directory", false);
      } else {
        std::string saved_root = test_root;
        std::string tmp_base = dns_tmp;
        std::string tmp_root = tmp_base + "/root";
        std::string tmp_dns = tmp_base + "/network-dns";
        bool root_ok = mkdir(tmp_root.c_str(), 0700) == 0;
        int dfd = root_ok ? open(tmp_dns.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600) : -1;
        bool dns_ok = dfd >= 0;
        if (dfd >= 0) close(dfd);
        if (!root_ok || !dns_ok) {
          check("BlockingGuard DNS fixture setup", false);
        } else {
          test_root = tmp_root;

          static int guard_enters = 0;
          static int guard_leaves = 0;
          guard_enters = 0;
          guard_leaves = 0;
          auto* prev_enter = idroid::threads::g_blocking_enter;
          auto* prev_leave = idroid::threads::g_blocking_leave;
          bool prev_worker = idroid::threads::t_constrained_worker;
          idroid::threads::g_blocking_enter = [](bool* active) {
            ++guard_enters;
            *active = true;
          };
          idroid::threads::g_blocking_leave = [](bool active) {
            if (active) ++guard_leaves;
          };
          idroid::threads::t_constrained_worker = true;

          const char host[] = "nonexistent.invalid";
          memcpy(gmem + kAddr, host, sizeof host - 1);
          *P<uint64_t>(kLen) = 16;
          uint64_t ra[6] = {0, 0, G(kData), G(kLen), G(kAddr), sizeof host - 1};
          (void)trap::resolve4(ra);

          idroid::threads::t_constrained_worker = prev_worker;
          idroid::threads::g_blocking_enter = prev_enter;
          idroid::threads::g_blocking_leave = prev_leave;
          test_root = saved_root;
          check("resolve4 enters and leaves BlockingGuard on constrained worker",
                guard_enters == 1 && guard_leaves == 1);
        }
        if (dns_ok) unlink(tmp_dns.c_str());
        if (root_ok) rmdir(tmp_root.c_str());
        rmdir(tmp_base.c_str());
      }
    }

    // Verify local_dgram bitset tracking across socketpair, dup, close/reuse, and unregistered fds.
    {
      trap::Sys sp = call(B_socketpair, {1, SOCK_DGRAM, 0, G(kData)});
      check("socketpair(AF_UNIX, SOCK_DGRAM) succeeds", !sp.err);
      if (!sp.err) {
        int* fds = P<int>(kData);
        int tx = fds[0], rx = fds[1];
        int small = 4096;
        timeval snd_to{0, 50000};
        setsockopt(rx, SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
        setsockopt(tx, SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
        setsockopt(tx, SOL_SOCKET, SO_SNDTIMEO, &snd_to, sizeof snd_to);
        int dup_tx = dup(tx);
        check("dup(AF_UNIX, SOCK_DGRAM) succeeds", dup_tx >= 0);
        if (dup_tx >= 0) {
          setsockopt(dup_tx, SOL_SOCKET, SO_SNDTIMEO, &snd_to, sizeof snd_to);
          trap::necp_duplicated(tx, dup_tx);
        }

        // Fill receiver buffer via dup_tx; local_dgram(dup_tx) must translate EAGAIN to ENOBUFS.
        memset(gmem + kData, 'x', 2048);
        int err = 0;
        for (int i = 0; i < 512; ++i) {
          trap::Sys sr = call(B_sendto, {static_cast<uint64_t>(dup_tx >= 0 ? dup_tx : tx),
                                         G(kData), 2048, 0, 0, 0});
          if (sr.err) {
            err = sr.err;
            break;
          }
        }
        check("AF_UNIX SOCK_DGRAM full receiver returns ENOBUFS via bitset",
              err == darwin::err(ENOBUFS));

        if (dup_tx >= 0) {
          trap::net_fd_closed(dup_tx);
          close(dup_tx);
        }
        trap::net_fd_closed(tx);
        close(tx);
        trap::net_fd_closed(rx);
        close(rx);

        // Reusing the exact same fd number for AF_INET SOCK_DGRAM must clear the local_dgram bit
        // (verified by observing EAGAIN rather than ENOBUFS on a full send/recv or nonblocking send).
        trap::Sys v4d = call(B_socket, {2, SOCK_DGRAM, 0});
        check("reused AF_INET SOCK_DGRAM socket opens", !v4d.err);
        if (!v4d.err) {
          int ufd = static_cast<int>(v4d.v0);
          int reused_fd = ufd;
          if (ufd != tx && dup2(ufd, tx) == tx) {
            trap::necp_duplicated(ufd, tx);
            trap::net_fd_closed(ufd);
            close(ufd);
            reused_fd = tx;
          }
          check("reused tx fd has local_dgram == false",
                reused_fd == tx && !trap::local_dgram(reused_fd));
          sockaddr_in sin{};
          sin.sin_family = AF_INET;
          sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
          if (bind(reused_fd, reinterpret_cast<sockaddr*>(&sin), sizeof sin) == 0) {
            socklen_t slen = sizeof sin;
            getsockname(reused_fd, reinterpret_cast<sockaddr*>(&sin), &slen);
            gmem[kAddr] = 16;
            gmem[kAddr + 1] = 2;
            *P<uint16_t>(kAddr + 2) = sin.sin_port;
            *P<uint32_t>(kAddr + 4) = sin.sin_addr.s_addr;
            trap::Sys sr = call(B_sendto, {static_cast<uint64_t>(reused_fd), G(kData), 16, 0, G(kAddr), 16});
            check("reused AF_INET SOCK_DGRAM sendto succeeds", !sr.err && sr.v0 == 16);
          }
          trap::net_fd_closed(reused_fd);
          close(reused_fd);
        }
      }

      // An unregistered AF_UNIX SOCK_DGRAM (e.g. from fileport::copy or host socketpair)
      // must still probe and translate EAGAIN to ENOBUFS.
      int native_pair[2] = {-1, -1};
      if (socketpair(AF_UNIX, SOCK_DGRAM, 0, native_pair) == 0) {
        int small = 4096;
        timeval snd_to{0, 50000};
        setsockopt(native_pair[1], SOL_SOCKET, SO_RCVBUF, &small, sizeof small);
        setsockopt(native_pair[0], SOL_SOCKET, SO_SNDBUF, &small, sizeof small);
        setsockopt(native_pair[0], SOL_SOCKET, SO_SNDTIMEO, &snd_to, sizeof snd_to);
        memset(gmem + kData, 'y', 2048);
        int err = 0;
        for (int i = 0; i < 512; ++i) {
          trap::Sys sr = call(B_sendto, {static_cast<uint64_t>(native_pair[0]),
                                         G(kData), 2048, 0, 0, 0});
          if (sr.err) {
            err = sr.err;
            break;
          }
        }
        check("unregistered AF_UNIX SOCK_DGRAM falls back to probe and returns ENOBUFS",
              err == darwin::err(ENOBUFS));

        // Concurrent invalidation of a cached live AF_UNIX SOCK_DGRAM fd must never return false.
        {
          std::atomic<bool> saw_false{false};
          for (int round = 0; round < 500 && !saw_false.load(std::memory_order_relaxed); ++round) {
            trap::Sys sp_live = call(B_socketpair, {1, SOCK_DGRAM, 0, G(kData)});
            if (sp_live.err) {
              saw_false.store(true, std::memory_order_relaxed);
              break;
            }
            int* lfds = P<int>(kData);
            int live = lfds[0], peer = lfds[1];
            std::atomic<bool> start{false};
            std::atomic<bool> checked_before{false};
            std::atomic<bool> invalidated{false};
            std::atomic<bool> checked_after{false};
            std::thread reader([&]() {
              while (!start.load(std::memory_order_acquire)) std::this_thread::yield();
              if (!trap::local_dgram(live)) saw_false.store(true, std::memory_order_relaxed);
              checked_before.store(true, std::memory_order_release);
              while (!invalidated.load(std::memory_order_acquire)) {
                if (!trap::local_dgram(live)) saw_false.store(true, std::memory_order_relaxed);
                std::this_thread::yield();
              }
              if (!trap::local_dgram(live)) saw_false.store(true, std::memory_order_relaxed);
              checked_after.store(true, std::memory_order_release);
            });
            start.store(true, std::memory_order_release);
            while (!checked_before.load(std::memory_order_acquire)) std::this_thread::yield();
            trap::net_fd_closed(live);
            invalidated.store(true, std::memory_order_release);
            while (!checked_after.load(std::memory_order_acquire)) std::this_thread::yield();
            reader.join();
            close(live);
            trap::net_fd_closed(peer);
            close(peer);
          }
          check("concurrent invalidation never makes local_dgram return false on live AF_UNIX SOCK_DGRAM",
                !saw_false.load(std::memory_order_relaxed));
        }

        // NecpReset::Fork clears cached local_dgram state so inherited/reopened slots probe live.
        {
          trap::Sys sp2 = call(B_socketpair, {1, SOCK_DGRAM, 0, G(kData)});
          if (!sp2.err) {
            int* pfds = P<int>(kData);
            int p0 = pfds[0], p1 = pfds[1];
            trap::necp_reset(trap::NecpReset::Fork);
            check("NecpReset::Fork keeps live AF_UNIX SOCK_DGRAM working via probe",
                  trap::local_dgram(p0));
            trap::net_fd_closed(p0);
            close(p0);
            trap::net_fd_closed(p1);
            close(p1);
            int devnull = open("/dev/null", O_RDONLY | O_CLOEXEC);
            if (devnull >= 0) {
              if (devnull != p0 && dup2(devnull, p0) == p0) {
                close(devnull);
                devnull = p0;
              }
              check("NecpReset::Fork does not misclassify reopened non-socket fd",
                    !trap::local_dgram(devnull));
              close(devnull);
            }
          }
        }

        close(native_pair[0]);
        close(native_pair[1]);
      }
    }
  }

  {
    auto count_open_fds = []() -> int {
      int n = 0;
      for (int fd = 0; fd < 1024; ++fd) {
        if (fcntl(fd, F_GETFD) >= 0) ++n;
      }
      return n;
    };
    const size_t pg = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    uint8_t* noacc = nullptr;
    uint8_t* ro = nullptr;
    const uint64_t hints[] = {vm::kGuestLo + (4ull << 20), vm::kGuestLo + (1ull << 32) + (4ull << 20),
                              vm::kGuestLo + (1ull << 33) + (4ull << 20)};
    for (uint64_t hint : hints) {
      void* p = mmap(reinterpret_cast<void*>(hint), 2 * pg, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
      if (p != MAP_FAILED) {
        noacc = static_cast<uint8_t*>(p);
        ro = noacc + pg;
        break;
      }
    }
    check("bad guest pointer test pages mapped", noacc != nullptr && ro != nullptr);
    if (noacc && ro) {
      // Seed valid lengths/headers into the page before protecting it read-only.
      struct MsgHeader {
        uint64_t name;
        uint32_t name_len;
        iovec* iov;
        int32_t count;
        uint64_t control;
        uint32_t control_len, flags;
      };
      // ro+0: socklen_t/uint32_t = 128
      uint32_t seed_len = 128;
      memcpy(ro + 0, &seed_len, sizeof seed_len);
      // ro+16: valid sockaddr_in for 127.0.0.1:0 (16 bytes)
      ro[16] = 16;
      ro[17] = 2;
      ro[20] = 127;
      ro[23] = 1;
      // ro+64: valid MsgHeader pointing to ro+16 (name) and ro+128 (iov)
      // ro+128: 1 iovec pointing to writable gmem+kData
      auto* ro_iov = reinterpret_cast<iovec*>(ro + 128);
      ro_iov[0].iov_base = gmem + kData;
      ro_iov[0].iov_len = 16;
      MsgHeader ro_hdr{};
      ro_hdr.name = reinterpret_cast<uint64_t>(ro + 16);
      ro_hdr.name_len = 16;
      ro_hdr.iov = ro_iov;
      ro_hdr.count = 1;
      memcpy(ro + 64, &ro_hdr, sizeof ro_hdr);
      // ro+192: socklen_t = 16 (for uuid_policy / timeval)
      uint32_t seed16 = 16;
      memcpy(ro + 192, &seed16, sizeof seed16);
      // ro+256: uint32_t = 4 (for necp COPY_INTERFACE id)
      uint32_t seed_if4 = 4;
      memcpy(ro + 256, &seed_if4, sizeof seed_if4);
      // ro+320: valid non-zero Endpoints for connectx (127.0.0.1:9)
      struct Endpoints {
        uint32_t srcif;
        uint64_t src;
        uint32_t src_len;
        uint64_t dst;
        uint32_t dst_len;
      };
      // ro+384: sockaddr_in 127.0.0.1:9
      ro[384] = 16;
      ro[385] = 2;
      ro[386] = 0;
      ro[387] = 9;
      ro[388] = 127;
      ro[391] = 1;
      Endpoints ep{};
      ep.dst = reinterpret_cast<uint64_t>(ro + 384);
      ep.dst_len = 16;
      memcpy(ro + 320, &ep, sizeof ep);

      check("mprotect bad guest pages",
            mprotect(noacc, pg, PROT_NONE) == 0 && mprotect(ro, pg, PROT_READ) == 0);

      const uint64_t kNoAcc = reinterpret_cast<uint64_t>(noacc);
      const uint64_t kRo = reinterpret_cast<uint64_t>(ro);

      // 1. socketpair: PROT_NONE / PROT_READ output pair returns EFAULT and leaks no fds.
      const int fds_before_sp = count_open_fds();
      check("socketpair PROT_NONE returns EFAULT",
            call(B_socketpair, {1, SOCK_STREAM, 0, kNoAcc}).err == darwin::EFAULT_);
      check("socketpair PROT_READ returns EFAULT",
            call(B_socketpair, {1, SOCK_STREAM, 0, kRo}).err == darwin::EFAULT_);
      check("socketpair EFAULT leaks no fds", count_open_fds() == fds_before_sp);

      // 2. bind / connect with PROT_NONE sockaddr.
      auto s_tcp = call(B_socket, {2, SOCK_STREAM, 0});
      if (!s_tcp.err) {
        int fd = static_cast<int>(s_tcp.v0);
        check("bind PROT_NONE returns EFAULT",
              call(B_bind, {uint64_t(fd), kNoAcc, 16}).err == darwin::EFAULT_);
        check("connect PROT_NONE returns EFAULT",
              call(B_connect, {uint64_t(fd), kNoAcc, 16}).err == darwin::EFAULT_);
        check("connectx PROT_NONE endpoints returns EFAULT",
              call(B_connectx, {uint64_t(fd), kNoAcc, 0, 0, 0, 0, 0, 0}).err == darwin::EFAULT_);

        // 3. getsockname / getpeername with PROT_NONE / PROT_READ.
        check("getsockname PROT_NONE len returns EFAULT",
              call(B_getsockname, {uint64_t(fd), G(kPeer), kNoAcc}).err == darwin::EFAULT_);
        *P<uint32_t>(kLen) = 16;
        check("getsockname PROT_READ dst returns EFAULT",
              call(B_getsockname, {uint64_t(fd), kRo + 16, G(kLen)}).err == darwin::EFAULT_);
        check("getsockname PROT_READ len returns EFAULT",
              call(B_getsockname, {uint64_t(fd), G(kPeer), kRo}).err == darwin::EFAULT_);

        // 4. setsockopt / getsockopt paths (SO_RCVTIMEO, SO_REUSEADDR, SO_NOSIGPIPE, SO_NECP_CLIENTUUID, IP_MULTICAST_TTL, MCAST_JOIN_GROUP).
        check("setsockopt SO_RCVTIMEO PROT_NONE returns EFAULT",
              call(B_setsockopt, {uint64_t(fd), 0xffff, 0x1006, kNoAcc, 16}).err == darwin::EFAULT_);
        check("getsockopt SO_RCVTIMEO PROT_READ len returns EFAULT",
              call(B_getsockopt, {uint64_t(fd), 0xffff, 0x1006, G(kData), kRo + 192}).err == darwin::EFAULT_);
        check("getsockopt SO_RCVTIMEO PROT_READ val returns EFAULT",
              call(B_getsockopt, {uint64_t(fd), 0xffff, 0x1006, kRo, G(kLen)}).err == darwin::EFAULT_);
        check("setsockopt SO_REUSEADDR PROT_NONE returns EFAULT",
              call(B_setsockopt, {uint64_t(fd), 0xffff, 0x0004, kNoAcc, 4}).err == darwin::EFAULT_);
        check("getsockopt SO_REUSEADDR PROT_READ len returns EFAULT",
              call(B_getsockopt, {uint64_t(fd), 0xffff, 0x0004, G(kData), kRo}).err == darwin::EFAULT_);
        *P<uint32_t>(kLen) = 4;
        check("getsockopt SO_REUSEADDR PROT_READ val returns EFAULT",
              call(B_getsockopt, {uint64_t(fd), 0xffff, 0x0004, kRo, G(kLen)}).err == darwin::EFAULT_);
        *P<uint32_t>(kLen) = 16;
        check("getsockopt SO_NOSIGPIPE PROT_READ val returns EFAULT",
              call(B_getsockopt, {uint64_t(fd), 0xffff, 0x1022, kRo, G(kLen)}).err == darwin::EFAULT_);
        check("setsockopt SO_NECP_CLIENTUUID PROT_NONE returns EFAULT",
              call(B_setsockopt, {uint64_t(fd), 0xffff, 0x1111, kNoAcc, 16}).err == darwin::EFAULT_);
        *P<uint32_t>(kLen) = 16;
        check("getsockopt SO_NECP_CLIENTUUID PROT_READ val returns EFAULT",
              call(B_getsockopt, {uint64_t(fd), 0xffff, 0x1111, kRo, G(kLen)}).err == darwin::EFAULT_);
        check("setsockopt IP_MULTICAST_TTL PROT_NONE returns EFAULT",
              call(B_setsockopt, {uint64_t(fd), IPPROTO_IP, 10, kNoAcc, 1}).err == darwin::EFAULT_);
        check("setsockopt MCAST_JOIN_GROUP PROT_NONE returns EFAULT",
              call(B_setsockopt, {uint64_t(fd), IPPROTO_IP, 80, kNoAcc, 132}).err == darwin::EFAULT_);

        // 5. sendmsg / recvmsg with PROT_NONE Header / iov / control.
        check("sendmsg PROT_NONE header returns EFAULT",
              call(B_sendmsg, {uint64_t(fd), kNoAcc, 0}).err == darwin::EFAULT_);
        check("recvmsg PROT_NONE header returns EFAULT",
              call(B_recvmsg, {uint64_t(fd), kNoAcc, 0}).err == darwin::EFAULT_);
        MsgHeader bad_iov{};
        bad_iov.iov = reinterpret_cast<iovec*>(noacc);
        bad_iov.count = 1;
        memcpy(gmem + kData, &bad_iov, sizeof bad_iov);
        check("sendmsg PROT_NONE iov returns EFAULT",
              call(B_sendmsg, {uint64_t(fd), G(kData), 0}).err == darwin::EFAULT_);
        MsgHeader bad_ctl{};
        bad_ctl.control = kNoAcc;
        bad_ctl.control_len = 16;
        memcpy(gmem + kData, &bad_ctl, sizeof bad_ctl);
        check("sendmsg PROT_NONE control returns EFAULT",
              call(B_sendmsg, {uint64_t(fd), G(kData), 0}).err == darwin::EFAULT_);

        // 6. recvmsg with PROT_READ header / name on a real loopback UDP socket (peer address populated).
        auto u_rx_s = call(B_socket, {2, SOCK_DGRAM, 0});
        auto u_tx_s = call(B_socket, {2, SOCK_DGRAM, 0});
        if (!u_rx_s.err && !u_tx_s.err) {
          int urx = static_cast<int>(u_rx_s.v0);
          int utx = static_cast<int>(u_tx_s.v0);
          darwin_in(kAddr, 0, htonl(INADDR_LOOPBACK));
          if (!call(B_bind, {uint64_t(urx), G(kAddr), 16}).err) {
            *P<uint32_t>(kLen) = 16;
            if (!call(B_getsockname, {uint64_t(urx), G(kPeer), G(kLen)}).err) {
              uint16_t uport = 0;
              memcpy(&uport, gmem + kPeer + 2, 2);
              sockaddr_in dst_in{};
              dst_in.sin_family = AF_INET;
              dst_in.sin_port = uport;
              dst_in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
              const char msg_byte = 'x';
              (void)sendto(utx, &msg_byte, 1, 0, reinterpret_cast<sockaddr*>(&dst_in), sizeof dst_in);
              check("recvmsg PROT_READ header returns EFAULT",
                    call(B_recvmsg, {uint64_t(urx), kRo + 64, MSG_DONTWAIT}).err == darwin::EFAULT_);
              (void)sendto(utx, &msg_byte, 1, 0, reinterpret_cast<sockaddr*>(&dst_in), sizeof dst_in);
              iovec wi{gmem + kData + 256, 16};
              memcpy(gmem + kData + 128, &wi, sizeof wi);
              MsgHeader ro_name_hdr{};
              ro_name_hdr.name = kRo + 16;
              ro_name_hdr.name_len = 16;
              ro_name_hdr.iov = reinterpret_cast<iovec*>(gmem + kData + 128);
              ro_name_hdr.count = 1;
              memcpy(gmem + kData, &ro_name_hdr, sizeof ro_name_hdr);
              check("recvmsg PROT_READ msg_name returns EFAULT",
                    call(B_recvmsg, {uint64_t(urx), G(kData), MSG_DONTWAIT}).err == darwin::EFAULT_);
            }
          }
          trap::net_fd_closed(utx);
          trap::net_fd_closed(urx);
          close(utx);
          close(urx);
        }

        trap::net_fd_closed(fd);
        close(fd);
      }

      // 7. accept with PROT_READ peer dst returns EFAULT and closes accepted fd.
      auto s_srv = call(B_socket, {2, SOCK_STREAM, 0});
      auto s_cli = call(B_socket, {2, SOCK_STREAM, 0});
      if (!s_srv.err && !s_cli.err) {
        int srv = static_cast<int>(s_srv.v0);
        int cli = static_cast<int>(s_cli.v0);
        darwin_in(kAddr, 0, htonl(INADDR_LOOPBACK));
        if (!call(B_bind, {uint64_t(srv), G(kAddr), 16}).err &&
            !call(B_listen, {uint64_t(srv), 4}).err) {
          *P<uint32_t>(kLen) = 16;
          if (!call(B_getsockname, {uint64_t(srv), G(kPeer), G(kLen)}).err) {
            uint16_t port = 0;
            memcpy(&port, gmem + kPeer + 2, 2);
            darwin_in(kAddr, port, htonl(INADDR_LOOPBACK));
            // connectx with PROT_READ bytes_sent returns EFAULT.
            Endpoints cep{};
            cep.dst = G(kAddr);
            cep.dst_len = 16;
            memcpy(gmem + kData, &cep, sizeof cep);
            check("connectx PROT_READ bytes_sent returns EFAULT",
                  call(B_connectx, {uint64_t(cli), G(kData), 0, 0, 0, 0, kRo, 0}).err == darwin::EFAULT_);
            const int fds_before_acc = count_open_fds();
            *P<uint32_t>(kLen) = 16;
            check("accept PROT_READ peer returns EFAULT",
                  call(B_accept, {uint64_t(srv), kRo + 16, G(kLen)}).err == darwin::EFAULT_);
            check("accept EFAULT closes accepted fd", count_open_fds() == fds_before_acc);
          }
        }
        trap::net_fd_closed(cli);
        trap::net_fd_closed(srv);
        close(cli);
        close(srv);
      }

      // 8. NECP client action: PROT_NONE / PROT_READ id and buf return EFAULT without leaking state.
      auto necp = call(B_necp_open, {});
      if (!necp.err) {
        int nfd = static_cast<int>(necp.v0);
        check("necp COPY_INTERFACE PROT_NONE id returns EFAULT",
              call(B_necp_client_action, {uint64_t(nfd), 9, kNoAcc, 4, G(2048), 48}).err == darwin::EFAULT_);
        check("necp COPY_INTERFACE PROT_READ buf returns EFAULT",
              call(B_necp_client_action, {uint64_t(nfd), 9, kRo + 256, 4, kRo, 48}).err == darwin::EFAULT_);
        memset(gmem + kData, 0, 16);
        check("necp ADD PROT_READ id_out returns EFAULT",
              call(B_necp_client_action, {uint64_t(nfd), 1, kRo, 16, G(kData), 9}).err == darwin::EFAULT_);
        // No leaked client from failed ADD: wildcard COPY_RESULT must return ENOENT.
        check("necp ADD EFAULT does not commit client",
              call(B_necp_client_action, {uint64_t(nfd), 4, 0, 0, G(2048), 256}).err == darwin::ENOENT_);
        // Real ADD succeeds, then COPY_RESULT to PROT_READ fails without consuming unread result.
        if (!call(B_necp_client_action, {uint64_t(nfd), 1, G(kAddr), 16, G(kData), 9}).err) {
          check("necp COPY_RESULT PROT_READ buf returns EFAULT",
                call(B_necp_client_action, {uint64_t(nfd), 4, G(kAddr), 16, kRo, 256}).err == darwin::EFAULT_);
          auto ok_res = call(B_necp_client_action, {uint64_t(nfd), 16, G(kAddr), 16, G(2048), 256});
          check("necp COPY_RESULT EFAULT preserves unread result", !ok_res.err && ok_res.v0 > 0);
        }
        trap::net_fd_closed(nfd);
        close(nfd);
      }

      munmap(noacc, 2 * pg);
    }
  }

  // SO_NOSIGPIPE on AF_INET and AF_UNIX: default 0, toggle via O_NOATIME, optlen validation,
  // dup alias sharing, accept() inheritance, and sendto/sendmsg SIGPIPE vs EPIPE.
  {
    auto get_nosig = [](int fd, uint32_t cap = 4, uint32_t* out_len = nullptr, int* out_val = nullptr) {
      *P<uint32_t>(kLen) = cap;
      *P<int>(kData) = 0x5a5a5a5a;
      auto r = call(B_getsockopt, {uint64_t(fd), 0xffff, 0x1022, G(kData), G(kLen)});
      if (out_len) *out_len = *P<uint32_t>(kLen);
      if (out_val) *out_val = *P<int>(kData);
      return r;
    };
    auto set_nosig = [](int fd, int val, uint32_t len = 4) {
      *P<int>(kData) = val;
      return call(B_setsockopt, {uint64_t(fd), 0xffff, 0x1022, G(kData), len});
    };

    const int domains[] = {2 /*AF_INET*/, 1 /*AF_UNIX*/};
    const int types[] = {SOCK_STREAM, SOCK_DGRAM};
    for (int dom : domains) {
      for (int type : types) {
        auto sr = call(B_socket, {uint64_t(dom), uint64_t(type), 0});
        check("SO_NOSIGPIPE socket opens", !sr.err);
        if (sr.err) continue;
        int fd = static_cast<int>(sr.v0);
        int alias = dup(fd);
        uint32_t len = 0;
        int val = -1;
        check("SO_NOSIGPIPE default is 0", !get_nosig(fd, 4, &len, &val).err && len == 4 && val == 0);
        check("SO_NOSIGPIPE set len=2 returns EINVAL", set_nosig(fd, 1, 2).err == darwin::EINVAL_);
        check("SO_NOSIGPIPE set len=0 returns EINVAL", set_nosig(fd, 1, 0).err == darwin::EINVAL_);
        check("SO_NOSIGPIPE set 1 succeeds", !set_nosig(fd, 1).err);
        check("SO_NOSIGPIPE get returns 1", !get_nosig(fd, 4, &len, &val).err && len == 4 && val == 1);
        check("SO_NOSIGPIPE dup alias sees 1", !get_nosig(alias, 4, &len, &val).err && len == 4 && val == 1);
        check("SO_NOSIGPIPE get len=2 truncates cleanly", !get_nosig(fd, 2, &len, &val).err && len == 2);
        check("SO_NOSIGPIPE set 5 reads back 1", !set_nosig(fd, 5).err && !get_nosig(fd, 4, &len, &val).err && val == 1);
        check("SO_NOSIGPIPE clear via alias reads back 0",
              !set_nosig(alias, 0).err && !get_nosig(fd, 4, &len, &val).err && val == 0);
        close(alias);
        trap::net_fd_closed(fd);
        close(fd);
      }
    }

    // accept() inherits listener's SO_NOSIGPIPE.
    auto ls = call(B_socket, {2, SOCK_STREAM, 0});
    auto cs = call(B_socket, {2, SOCK_STREAM, 0});
    check("SO_NOSIGPIPE accept setup sockets open", !ls.err && !cs.err);
    if (!ls.err && !cs.err) {
      int lfd = static_cast<int>(ls.v0), cfd = static_cast<int>(cs.v0);
      darwin_in(kAddr, 0, htonl(INADDR_LOOPBACK));
      bool bound = !set_nosig(lfd, 1).err && !call(B_bind, {uint64_t(lfd), G(kAddr), 16}).err &&
                   !call(B_listen, {uint64_t(lfd), 4}).err;
      check("SO_NOSIGPIPE accept listener bind/listen succeeds", bound);
      if (bound) {
        *P<uint32_t>(kLen) = 16;
        bool named = !call(B_getsockname, {uint64_t(lfd), G(kPeer), G(kLen)}).err;
        check("SO_NOSIGPIPE accept getsockname succeeds", named);
        if (named) {
          uint16_t port = 0;
          memcpy(&port, gmem + kPeer + 2, 2);
          darwin_in(kAddr, port, htonl(INADDR_LOOPBACK));
          bool connected = !call(B_connect, {uint64_t(cfd), G(kAddr), 16}).err;
          check("SO_NOSIGPIPE accept connect succeeds", connected);
          if (connected) {
            auto ar = call(B_accept, {uint64_t(lfd), 0, 0});
            check("SO_NOSIGPIPE accept succeeds", !ar.err);
            if (!ar.err) {
              int afd = static_cast<int>(ar.v0);
              uint32_t len = 0;
              int val = -1;
              check("accept inherits listener SO_NOSIGPIPE",
                    !get_nosig(afd, 4, &len, &val).err && len == 4 && val == 1);
              trap::net_fd_closed(afd);
              close(afd);
            }
          }
        }
      }
      trap::net_fd_closed(cfd);
      trap::net_fd_closed(lfd);
      close(cfd);
      close(lfd);
    }

    // Broken AF_UNIX stream socket: SO_NOSIGPIPE=1 and Darwin MSG_NOSIGNAL (0x80000) return
    // EPIPE without SIGPIPE; default SO_NOSIGPIPE=0 without MSG_NOSIGNAL raises SIGPIPE.
    constexpr uint64_t kDarwinMsgNoSignal = 0x80000;
    struct MsgHdr {
      uint64_t name;
      uint32_t name_len;
      iovec* iov;
      int32_t count;
      uint64_t control;
      uint32_t control_len, flags;
    };
    int sp[2] = {-1, -1};
    bool paired = socketpair(AF_UNIX, SOCK_STREAM, 0, sp) == 0;
    check("broken unix stream socketpair opens", paired);
    if (paired) {
      close(sp[1]);
      gmem[kData] = 'x';
      iovec iov{gmem + kData, 1};
      memcpy(gmem + kAddr, &iov, sizeof iov);
      MsgHdr mh{};
      mh.iov = reinterpret_cast<iovec*>(gmem + kAddr);
      mh.count = 1;
      memcpy(gmem + kPeer, &mh, sizeof mh);
      check("broken unix sendto with Darwin MSG_NOSIGNAL and SO_NOSIGPIPE=0 returns EPIPE",
            call(B_sendto, {uint64_t(sp[0]), G(kData), 1, kDarwinMsgNoSignal, 0, 0}).err == darwin::EPIPE_);
      check("broken unix sendmsg with Darwin MSG_NOSIGNAL and SO_NOSIGPIPE=0 returns EPIPE",
            call(B_sendmsg, {uint64_t(sp[0]), G(kPeer), kDarwinMsgNoSignal}).err == darwin::EPIPE_);
      check("broken unix sendto with SO_NOSIGPIPE=1 returns EPIPE",
            !set_nosig(sp[0], 1).err &&
            call(B_sendto, {uint64_t(sp[0]), G(kData), 1, 0, 0, 0}).err == darwin::EPIPE_);
      check("broken unix sendmsg with SO_NOSIGPIPE=1 returns EPIPE",
            call(B_sendmsg, {uint64_t(sp[0]), G(kPeer), 0}).err == darwin::EPIPE_);
      check("broken unix clear SO_NOSIGPIPE to 0", !set_nosig(sp[0], 0).err);
      fflush(stdout);
      pid_t child = fork();
      if (child == 0) {
        signal(SIGPIPE, SIG_DFL);
        (void)call(B_sendto, {uint64_t(sp[0]), G(kData), 1, 0, 0, 0});
        _exit(0);
      }
      int st = 0;
      check("broken unix sendto with SO_NOSIGPIPE=0 raises SIGPIPE",
            child > 0 && waitpid(child, &st, 0) == child && WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE);
      trap::net_fd_closed(sp[0]);
      close(sp[0]);
    }

    // Never-connected and listening TCP sockets return ENOTCONN without raising SIGPIPE,
    // while a broken established TCP socket still raises SIGPIPE when SO_NOSIGPIPE=0.
    {
      auto fs = call(B_socket, {2, SOCK_STREAM, 0});
      check("fresh tcp socket opens", !fs.err);
      if (!fs.err) {
        int fd = static_cast<int>(fs.v0);
        gmem[kData] = 't';
        iovec iov{gmem + kData, 1};
        memcpy(gmem + kAddr, &iov, sizeof iov);
        MsgHdr mh{};
        mh.iov = reinterpret_cast<iovec*>(gmem + kAddr);
        mh.count = 1;
        memcpy(gmem + kPeer, &mh, sizeof mh);
        check("fresh tcp net_tcp_unconnected is true", trap::net_tcp_unconnected(fd));
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
          signal(SIGPIPE, SIG_DFL);
          auto r1 = call(B_sendto, {uint64_t(fd), G(kData), 1, 0, 0, 0});
          auto r2 = call(B_sendmsg, {uint64_t(fd), G(kPeer), 0});
          _exit((r1.err == darwin::err(ENOTCONN) && r2.err == darwin::err(ENOTCONN)) ? 0 : 1);
        }
        int st = 0;
        check("fresh tcp sendto/sendmsg returns ENOTCONN without SIGPIPE",
              child > 0 && waitpid(child, &st, 0) == child && WIFEXITED(st) && WEXITSTATUS(st) == 0);

        darwin_in(kAddr, 0, htonl(INADDR_LOOPBACK));
        bool listening = !call(B_bind, {uint64_t(fd), G(kAddr), 16}).err &&
                         !call(B_listen, {uint64_t(fd), 4}).err;
        check("listening tcp bind/listen succeeds", listening);
        if (listening) {
          check("listening tcp net_tcp_unconnected is true", trap::net_tcp_unconnected(fd));
          iovec liov{gmem + kData, 1};
          memcpy(gmem + kAddr, &liov, sizeof liov);
          fflush(stdout);
          pid_t lchild = fork();
          if (lchild == 0) {
            signal(SIGPIPE, SIG_DFL);
            auto r1 = call(B_sendto, {uint64_t(fd), G(kData), 1, 0, 0, 0});
            auto r2 = call(B_sendmsg, {uint64_t(fd), G(kPeer), 0});
            _exit((r1.err == darwin::err(ENOTCONN) && r2.err == darwin::err(ENOTCONN)) ? 0 : 1);
          }
          int lst = 0;
          check("listening tcp sendto/sendmsg returns ENOTCONN without SIGPIPE",
                lchild > 0 && waitpid(lchild, &lst, 0) == lchild && WIFEXITED(lst) && WEXITSTATUS(lst) == 0);

          // Connect a client to the listener, shut down its write half, and verify
          // established broken TCP still honors SO_NOSIGPIPE and raises SIGPIPE when 0.
          *P<uint32_t>(kLen) = 16;
          if (!call(B_getsockname, {uint64_t(fd), G(kPeer), G(kLen)}).err) {
            uint16_t port = 0;
            memcpy(&port, gmem + kPeer + 2, 2);
            auto cs = call(B_socket, {2, SOCK_STREAM, 0});
            if (!cs.err) {
              int cfd = static_cast<int>(cs.v0);
              darwin_in(kAddr, port, htonl(INADDR_LOOPBACK));
              if (!call(B_connect, {uint64_t(cfd), G(kAddr), 16}).err) {
                auto ar = call(B_accept, {uint64_t(fd), 0, 0});
                int afd = ar.err ? -1 : static_cast<int>(ar.v0);
                check("connected tcp net_tcp_unconnected is false", !trap::net_tcp_unconnected(cfd));
                check("connected tcp shutdown(SHUT_WR) succeeds", shutdown(cfd, SHUT_WR) == 0);
                check("broken tcp sendto with SO_NOSIGPIPE=1 returns EPIPE",
                      !set_nosig(cfd, 1).err &&
                      call(B_sendto, {uint64_t(cfd), G(kData), 1, 0, 0, 0}).err == darwin::EPIPE_);
                check("broken tcp clear SO_NOSIGPIPE to 0", !set_nosig(cfd, 0).err);
                fflush(stdout);
                pid_t tchild = fork();
                if (tchild == 0) {
                  signal(SIGPIPE, SIG_DFL);
                  (void)call(B_sendto, {uint64_t(cfd), G(kData), 1, 0, 0, 0});
                  _exit(0);
                }
                int tst = 0;
                check("broken tcp sendto with SO_NOSIGPIPE=0 raises SIGPIPE",
                      tchild > 0 && waitpid(tchild, &tst, 0) == tchild &&
                      WIFSIGNALED(tst) && WTERMSIG(tst) == SIGPIPE);
                if (afd >= 0) {
                  trap::net_fd_closed(afd);
                  close(afd);
                }
              }
              trap::net_fd_closed(cfd);
              close(cfd);
            }
          }
        }
        trap::net_fd_closed(fd);
        close(fd);
      }

      // Raw/received TCP socket (no prior B_socket): net_fd_received() and B_listen
      // initialize g_tcp_unconnected / SocketMeta so write/writev and connect() track state.
      int raw_tcp = socket(AF_INET, SOCK_STREAM, 0);
      check("raw tcp socket opens", raw_tcp >= 0);
      if (raw_tcp >= 0) {
        trap::net_fd_received(raw_tcp);
        check("received unconnected tcp sets net_tcp_unconnected", trap::net_tcp_unconnected(raw_tcp));
        trap::net_fd_closed(raw_tcp);
        check("after net_fd_closed net_tcp_unconnected is false", !trap::net_tcp_unconnected(raw_tcp));
        darwin_in(kAddr, 0, htonl(INADDR_LOOPBACK));
        bool raw_listening = !call(B_bind, {uint64_t(raw_tcp), G(kAddr), 16}).err &&
                             !call(B_listen, {uint64_t(raw_tcp), 4}).err;
        check("raw tcp B_listen sets net_tcp_unconnected",
              raw_listening && trap::net_tcp_unconnected(raw_tcp));
        trap::net_fd_closed(raw_tcp);
        close(raw_tcp);
      }

      // Connect-refused TCP socket: connect() fails with ECONNREFUSED and clears
      // g_tcp_unconnected / marks connect_attempted, so subsequent sends return EPIPE
      // and raise SIGPIPE when unsuppressed (matching XNU).
      int probe = socket(AF_INET, SOCK_STREAM, 0);
      if (probe >= 0) {
        sockaddr_in sa{};
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        socklen_t sl = sizeof sa;
        uint16_t closed_port = 0;
        if (bind(probe, reinterpret_cast<sockaddr*>(&sa), sizeof sa) == 0 &&
            getsockname(probe, reinterpret_cast<sockaddr*>(&sa), &sl) == 0) {
          closed_port = sa.sin_port;
        }
        close(probe);
        if (closed_port != 0) {
          auto rts = call(B_socket, {2, SOCK_STREAM, 0});
          check("refused tcp socket opens", !rts.err);
          if (!rts.err) {
            int rfd = static_cast<int>(rts.v0);
            darwin_in(kAddr, closed_port, htonl(INADDR_LOOPBACK));
            auto cr = call(B_connect, {uint64_t(rfd), G(kAddr), 16});
            check("refused tcp connect returns ECONNREFUSED", cr.err == darwin::ECONNREFUSED_);
            check("refused tcp net_tcp_unconnected is false", !trap::net_tcp_unconnected(rfd));
            check("refused tcp sendto with SO_NOSIGPIPE=1 returns EPIPE",
                  !set_nosig(rfd, 1).err &&
                  call(B_sendto, {uint64_t(rfd), G(kData), 1, 0, 0, 0}).err == darwin::EPIPE_);
            check("refused tcp clear SO_NOSIGPIPE to 0", !set_nosig(rfd, 0).err);
            fflush(stdout);
            pid_t rchild = fork();
            if (rchild == 0) {
              signal(SIGPIPE, SIG_DFL);
              (void)call(B_sendto, {uint64_t(rfd), G(kData), 1, 0, 0, 0});
              _exit(0);
            }
            int rst = 0;
            check("refused tcp sendto with SO_NOSIGPIPE=0 raises SIGPIPE",
                  rchild > 0 && waitpid(rchild, &rst, 0) == rchild &&
                  WIFSIGNALED(rst) && WTERMSIG(rst) == SIGPIPE);
            trap::net_fd_closed(rfd);
            close(rfd);
          }
        }
      }

      // Blocking suppressed send while another thread closes or replaces the descriptor
      // with a fresh unconnected TCP socket (without SO_NOSIGPIPE): finish_socket_epipe()
      // must use the state captured before entering the host send, returning EPIPE without
      // raising SIGPIPE or misclassifying the in-flight send as ENOTCONN.
      static std::atomic<int> race_sigpipe_count{0};
      auto run_blocking_fd_race = [&](bool replace_with_unconnected_tcp, bool use_sendmsg) -> bool {
        struct sigaction sa{}, old_sa{};
        sa.sa_handler = [](int) { race_sigpipe_count.fetch_add(1, std::memory_order_relaxed); };
        sigemptyset(&sa.sa_mask);
        race_sigpipe_count.store(0, std::memory_order_release);
        if (sigaction(SIGPIPE, &sa, &old_sa) != 0) return false;

        int sp[2] = {-1, -1};
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sp) != 0) {
          sigaction(SIGPIPE, &old_sa, nullptr);
          return false;
        }
        int sp0_keep = dup(sp[0]);
        if (sp0_keep < 0) {
          close(sp[0]);
          close(sp[1]);
          sigaction(SIGPIPE, &old_sa, nullptr);
          return false;
        }
        int small_buf = 4096;
        setsockopt(sp[0], SOL_SOCKET, SO_SNDBUF, &small_buf, sizeof small_buf);
        setsockopt(sp[1], SOL_SOCKET, SO_RCVBUF, &small_buf, sizeof small_buf);
        if (set_nosig(sp[0], 1).err) {
          close(sp0_keep);
          close(sp[0]);
          close(sp[1]);
          sigaction(SIGPIPE, &old_sa, nullptr);
          return false;
        }
        char fill[4096];
        memset(fill, 'f', sizeof fill);
        while (send(sp[0], fill, sizeof fill, MSG_DONTWAIT) > 0) {}
        while (send(sp[0], fill, 1, MSG_DONTWAIT) > 0) {}
        gmem[kData] = 'r';
        iovec riov{gmem + kData, 1};
        memcpy(gmem + kAddr, &riov, sizeof riov);
        MsgHdr rmh{};
        rmh.iov = reinterpret_cast<iovec*>(gmem + kAddr);
        rmh.count = 1;
        memcpy(gmem + kPeer, &rmh, sizeof rmh);

        std::atomic<int> send_err{-1};
        static std::atomic<bool> entered_blocking{false};
        entered_blocking.store(false, std::memory_order_release);
        std::atomic<long> sender_tid{0};
        auto prev_enter = idroid::threads::g_blocking_enter;
        auto prev_leave = idroid::threads::g_blocking_leave;
        idroid::threads::g_blocking_enter = [](bool* active) {
          entered_blocking.store(true, std::memory_order_release);
          *active = false;
        };
        idroid::threads::g_blocking_leave = nullptr;
        std::thread sender([&] {
          sender_tid.store(static_cast<long>(syscall(SYS_gettid)), std::memory_order_release);
          idroid::threads::t_constrained_worker = true;
          trap::Sys r = use_sendmsg
                            ? call(B_sendmsg, {uint64_t(sp[0]), G(kPeer), 0})
                            : call(B_sendto, {uint64_t(sp[0]), G(kData), 1, 0, 0, 0});
          idroid::threads::t_constrained_worker = false;
          send_err.store(r.err, std::memory_order_release);
        });
        while (!entered_blocking.load(std::memory_order_acquire)) std::this_thread::yield();
        long tid = sender_tid.load(std::memory_order_acquire);
        char stat_path[64];
        snprintf(stat_path, sizeof stat_path, "/proc/self/task/%ld/stat", tid);
        for (int tries = 0; tries < 200; ++tries) {
          FILE* sf = fopen(stat_path, "r");
          if (sf) {
            char buf[256] = {};
            size_t n = fread(buf, 1, sizeof buf - 1, sf);
            fclose(sf);
            if (n > 0) {
              const char* rparen = strrchr(buf, ')');
              if (rparen && rparen[1] == ' ' && rparen[2] == 'S') break;
            }
          }
          usleep(1000);
        }
        usleep(2000);
        if (replace_with_unconnected_tcp) {
          auto fresh = call(B_socket, {2, SOCK_STREAM, 0});
          if (!fresh.err) {
            int ffd = static_cast<int>(fresh.v0);
            if (dup2(ffd, sp[0]) == sp[0]) trap::necp_duplicated(ffd, sp[0]);
            trap::net_fd_closed(ffd);
            close(ffd);
          }
        } else {
          trap::net_fd_closed(sp[0]);
          close(sp[0]);
        }
        // Trigger EPIPE (rather than ECONNRESET from closing sp[1] with unread data)
        // on the original socket while sp[0] is already closed or replaced.
        shutdown(sp0_keep, SHUT_WR);
        sender.join();
        close(sp0_keep);
        close(sp[1]);
        idroid::threads::g_blocking_enter = prev_enter;
        idroid::threads::g_blocking_leave = prev_leave;
        if (replace_with_unconnected_tcp) {
          trap::net_fd_closed(sp[0]);
          close(sp[0]);
        }
        sigaction(SIGPIPE, &old_sa, nullptr);
        const int err = send_err.load(std::memory_order_acquire);
        const int sigs = race_sigpipe_count.load(std::memory_order_acquire);
        if (err != darwin::EPIPE_ || sigs != 0) {
          printf("  (blocking fd race: replace=%d sendmsg=%d err=%d sigpipe=%d)\n",
                 replace_with_unconnected_tcp ? 1 : 0, use_sendmsg ? 1 : 0, err, sigs);
          return false;
        }
        return true;
      };
      check("blocking suppressed sendto survives concurrent close without SIGPIPE",
            run_blocking_fd_race(false, false));
      check("blocking suppressed sendto survives concurrent dup2(unconnected tcp) without SIGPIPE or ENOTCONN",
            run_blocking_fd_race(true, false));
      check("blocking suppressed sendmsg survives concurrent close without SIGPIPE",
            run_blocking_fd_race(false, true));
      check("blocking suppressed sendmsg survives concurrent dup2(unconnected tcp) without SIGPIPE or ENOTCONN",
            run_blocking_fd_race(true, true));
    }

    // AF_UNIX SOCK_DGRAM after shutdown(SHUT_WR): respects SO_NOSIGPIPE and MSG_NOSIGNAL,
    // raises SIGPIPE across sendto/sendmsg/net_dgram_write when unsuppressed, and returns
    // EPIPE when SIGPIPE is ignored or blocked.
    int dp[2] = {-1, -1};
    bool dpaired = socketpair(AF_UNIX, SOCK_DGRAM, 0, dp) == 0;
    check("broken unix dgram socketpair opens", dpaired);
    if (dpaired) {
      check("unix dgram shutdown(SHUT_WR) succeeds", shutdown(dp[0], SHUT_WR) == 0);
      gmem[kData] = 'd';
      iovec diov{gmem + kData, 1};
      memcpy(gmem + kAddr, &diov, sizeof diov);
      MsgHdr dmh{};
      dmh.iov = reinterpret_cast<iovec*>(gmem + kAddr);
      dmh.count = 1;
      memcpy(gmem + kPeer, &dmh, sizeof dmh);
      check("unix dgram sendto with Darwin MSG_NOSIGNAL returns EPIPE",
            call(B_sendto, {uint64_t(dp[0]), G(kData), 1, kDarwinMsgNoSignal, 0, 0}).err == darwin::EPIPE_);
      check("unix dgram sendmsg with Darwin MSG_NOSIGNAL returns EPIPE",
            call(B_sendmsg, {uint64_t(dp[0]), G(kPeer), kDarwinMsgNoSignal}).err == darwin::EPIPE_);
      check("unix dgram sendto with SO_NOSIGPIPE=1 returns EPIPE",
            !set_nosig(dp[0], 1).err &&
            call(B_sendto, {uint64_t(dp[0]), G(kData), 1, 0, 0, 0}).err == darwin::EPIPE_);
      check("unix dgram net_dgram_write with SO_NOSIGPIPE=1 returns EPIPE",
            trap::net_dgram_write(dp[0], &diov, 1).err == darwin::EPIPE_);
      check("unix dgram clear SO_NOSIGPIPE to 0", !set_nosig(dp[0], 0).err);

      auto expect_dgram_sigpipe = [&](const char* label, auto&& op) {
        fflush(stdout);
        pid_t child = fork();
        if (child == 0) {
          signal(SIGPIPE, SIG_DFL);
          (void)op();
          _exit(0);
        }
        int st = 0;
        check(label,
              child > 0 && waitpid(child, &st, 0) == child && WIFSIGNALED(st) && WTERMSIG(st) == SIGPIPE);
      };
      expect_dgram_sigpipe("unix dgram sendto with SO_NOSIGPIPE=0 raises SIGPIPE",
                           [&] { return call(B_sendto, {uint64_t(dp[0]), G(kData), 1, 0, 0, 0}); });
      expect_dgram_sigpipe("unix dgram sendmsg with SO_NOSIGPIPE=0 raises SIGPIPE",
                           [&] { return call(B_sendmsg, {uint64_t(dp[0]), G(kPeer), 0}); });
      expect_dgram_sigpipe("unix dgram net_dgram_write with SO_NOSIGPIPE=0 raises SIGPIPE",
                           [&] { return trap::net_dgram_write(dp[0], &diov, 1); });

      fflush(stdout);
      pid_t ign_child = fork();
      if (ign_child == 0) {
        signal(SIGPIPE, SIG_IGN);
        auto r1 = call(B_sendto, {uint64_t(dp[0]), G(kData), 1, 0, 0, 0});
        auto r2 = call(B_sendmsg, {uint64_t(dp[0]), G(kPeer), 0});
        auto r3 = trap::net_dgram_write(dp[0], &diov, 1);
        _exit((r1.err == darwin::EPIPE_ && r2.err == darwin::EPIPE_ && r3.err == darwin::EPIPE_) ? 0 : 1);
      }
      int ist = 0;
      check("unix dgram sends with SIG_IGN return EPIPE",
            ign_child > 0 && waitpid(ign_child, &ist, 0) == ign_child &&
            WIFEXITED(ist) && WEXITSTATUS(ist) == 0);

      fflush(stdout);
      pid_t blk_child = fork();
      if (blk_child == 0) {
        signal(SIGPIPE, SIG_DFL);
        sigset_t set, pend;
        sigemptyset(&set);
        sigaddset(&set, SIGPIPE);
        sigprocmask(SIG_BLOCK, &set, nullptr);
        auto r1 = call(B_sendto, {uint64_t(dp[0]), G(kData), 1, 0, 0, 0});
        sigemptyset(&pend);
        sigpending(&pend);
        _exit((r1.err == darwin::EPIPE_ && sigismember(&pend, SIGPIPE)) ? 0 : 1);
      }
      int bst = 0;
      check("unix dgram sendto with blocked SIGPIPE returns EPIPE and leaves SIGPIPE pending",
            blk_child > 0 && waitpid(blk_child, &bst, 0) == blk_child &&
            WIFEXITED(bst) && WEXITSTATUS(bst) == 0);

      trap::net_fd_closed(dp[0]);
      trap::net_fd_closed(dp[1]);
      close(dp[0]);
      close(dp[1]);
    }
  }

  // AF_UNIX SOL_LOCAL peer identity options: LOCAL_PEERCRED (1), LOCAL_PEERPID (2),
  // LOCAL_PEEREPID (3), LOCAL_PEERTOKEN (6).
  {
    struct Xucred {
      uint32_t cr_version;
      uint32_t cr_uid;
      int16_t cr_ngroups;
      int16_t pad;
      uint32_t cr_groups[16];
    };
    static_assert(sizeof(Xucred) == 76);

    proc::PeerIdentity custom{};
    custom.pid = 77;
    custom.cred.ruid = 501;
    custom.cred.euid = 501;
    custom.cred.svuid = 501;
    custom.cred.rgid = 20;
    custom.cred.egid = 80;
    custom.cred.svgid = 20;
    custom.cred.ngroups = 4;
    custom.cred.groups[0] = 80;
    custom.cred.groups[1] = 12;
    custom.cred.groups[2] = 80;  // duplicate should be deduplicated
    custom.cred.groups[3] = 99;
    proc::peer_identity_stub = custom;
    proc::peer_identity_lookup = proc::PeerLookup::kLiveGuest;
    proc::peer_identity_override = true;
    trap::audit_identity_stub = {100042, 501};

    int sp[2] = {-1, -1};
    int dp[2] = {-1, -1};
    int unconn_s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    int unconn_d = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    check("local peer test sockets created",
          socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) == 0 &&
          socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, dp) == 0 &&
          unconn_s >= 0 && unconn_d >= 0);

    // 1. Connected SOCK_STREAM returns exact peer cred, pid, epid, and audit token.
    memset(gmem + kData, 0xaa, 128);
    *P<uint32_t>(kLen) = sizeof(Xucred);
    auto r_cred = call(B_getsockopt, {uint64_t(sp[0]), 0, 1, G(kData), G(kLen)});
    Xucred xu{};
    memcpy(&xu, gmem + kData, sizeof xu);
    bool trail_zero = (xu.pad == 0);
    for (int i = 3; i < 16; ++i) trail_zero &= (xu.cr_groups[i] == 0);
    check("LOCAL_PEERCRED on connected stream returns 76-byte xucred",
          !r_cred.err && *P<uint32_t>(kLen) == 76 && xu.cr_version == 0 &&
          xu.cr_uid == 501 && xu.cr_ngroups == 3 &&
          xu.cr_groups[0] == 80 && xu.cr_groups[1] == 12 && xu.cr_groups[2] == 99 &&
          trail_zero);

    for (int opt : {2, 3}) {
      *P<int32_t>(kData) = -1;
      *P<uint32_t>(kLen) = sizeof(int32_t);
      auto r = call(B_getsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), G(kData), G(kLen)});
      check(opt == 2 ? "LOCAL_PEERPID on connected stream" : "LOCAL_PEEREPID on connected stream",
            !r.err && *P<uint32_t>(kLen) == 4 && *P<int32_t>(kData) == 77);
    }

    memset(gmem + kData, 0xaa, 32);
    *P<uint32_t>(kLen) = 32;
    auto r_tok = call(B_getsockopt, {uint64_t(sp[0]), 0, 6, G(kData), G(kLen)});
    int32_t tok[8] = {};
    memcpy(tok, gmem + kData, sizeof tok);
    check("LOCAL_PEERTOKEN on connected stream returns matching audit_token_t",
          !r_tok.err && *P<uint32_t>(kLen) == 32 &&
          tok[0] == 501 && tok[1] == 501 && tok[2] == 80 && tok[3] == 501 &&
          tok[4] == 20 && tok[5] == 77 && tok[6] == 100042 && tok[7] == 1);

    // 2. Connected SOCK_DGRAM: LOCAL_PEERCRED -> EINVAL; PID/EPID/TOKEN succeed.
    *P<uint32_t>(kLen) = sizeof(Xucred);
    check("LOCAL_PEERCRED on connected dgram returns EINVAL",
          call(B_getsockopt, {uint64_t(dp[0]), 0, 1, G(kData), G(kLen)}).err == darwin::EINVAL_);
    *P<uint32_t>(kLen) = 4;
    check("LOCAL_PEERPID on connected dgram succeeds",
          !call(B_getsockopt, {uint64_t(dp[0]), 0, 2, G(kData), G(kLen)}).err &&
          *P<uint32_t>(kLen) == 4 && *P<int32_t>(kData) == 77);
    *P<uint32_t>(kLen) = 4;
    check("LOCAL_PEEREPID on connected dgram succeeds",
          !call(B_getsockopt, {uint64_t(dp[0]), 0, 3, G(kData), G(kLen)}).err &&
          *P<uint32_t>(kLen) == 4 && *P<int32_t>(kData) == 77);
    *P<uint32_t>(kLen) = 32;
    check("LOCAL_PEERTOKEN on connected dgram succeeds",
          !call(B_getsockopt, {uint64_t(dp[0]), 0, 6, G(kData), G(kLen)}).err &&
          *P<uint32_t>(kLen) == 32 && *P<int32_t>(kData + 20) == 77);

    // 3. Unconnected STREAM -> ENOTCONN for all 4; unconnected DGRAM -> EINVAL for CRED, ENOTCONN for others.
    for (int opt : {1, 2, 3, 6}) {
      *P<uint32_t>(kLen) = 76;
      check("unconnected stream SOL_LOCAL returns ENOTCONN",
            call(B_getsockopt, {uint64_t(unconn_s), 0, uint64_t(opt), G(kData), G(kLen)}).err == darwin::ENOTCONN_);
      *P<uint32_t>(kLen) = 76;
      const int want_d = (opt == 1) ? darwin::EINVAL_ : darwin::ENOTCONN_;
      check("unconnected dgram SOL_LOCAL returns XNU errno",
            call(B_getsockopt, {uint64_t(unconn_d), 0, uint64_t(opt), G(kData), G(kLen)}).err == want_d);
    }

    // 4. Buffer sizing & truncation (sooptcopyout), NULL pointers, and EFAULT.
    const struct {
      int opt;
      uint32_t sz;
    } opt_sizes[] = {{1, 76}, {2, 4}, {3, 4}, {6, 32}};
    for (auto [opt, sz] : opt_sizes) {
      *P<uint32_t>(kLen) = sz + 16;
      check("SOL_LOCAL larger buffer writes exact size",
            !call(B_getsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), G(kData), G(kLen)}).err &&
            *P<uint32_t>(kLen) == sz);
      *P<uint32_t>(kLen) = sz - 1;
      check("SOL_LOCAL smaller buffer truncates cleanly",
            !call(B_getsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), G(kData), G(kLen)}).err &&
            *P<uint32_t>(kLen) == sz - 1);
      *P<uint32_t>(kLen) = 0;
      check("SOL_LOCAL zero buffer succeeds with len 0",
            !call(B_getsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), G(kData), G(kLen)}).err &&
            *P<uint32_t>(kLen) == 0);
      *P<uint32_t>(kLen) = sz;
      check("SOL_LOCAL NULL optval succeeds with len 0",
            !call(B_getsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), 0, G(kLen)}).err &&
            *P<uint32_t>(kLen) == 0);
      check("SOL_LOCAL NULL optlen returns EFAULT",
            call(B_getsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), G(kData), 0}).err == darwin::EFAULT_);
      check("SOL_LOCAL NULL optval and optlen on connected returns EFAULT",
            call(B_getsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), 0, 0}).err == darwin::EFAULT_);
      check("SOL_LOCAL NULL optval and optlen on unconnected returns ENOTCONN",
            call(B_getsockopt, {uint64_t(unconn_s), 0, uint64_t(opt), 0, 0}).err == darwin::ENOTCONN_);
      check("SOL_LOCAL setsockopt on connected returns EOPNOTSUPP",
            call(B_setsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), G(kData), sz}).err == darwin::EOPNOTSUPP_);
      check("SOL_LOCAL setsockopt on unconnected returns EOPNOTSUPP",
            call(B_setsockopt, {uint64_t(unconn_s), 0, uint64_t(opt), G(kData), sz}).err == darwin::EOPNOTSUPP_);
      check("SOL_LOCAL setsockopt NULL optval with zero len returns EOPNOTSUPP",
            call(B_setsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), 0, 0}).err == darwin::EOPNOTSUPP_);
      check("SOL_LOCAL setsockopt NULL optval with nonzero len returns EFAULT",
            call(B_setsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), 0, sz}).err == darwin::EFAULT_);
    }

    // Listening AF_UNIX SOCK_STREAM socket: Linux unix_listen() populates SO_PEERCRED
    // with the listener's own PID, so SO_ACCEPTCONN must still fail with ENOTCONN.
    int listen_s = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listen_s >= 0) {
      sockaddr_un abs_un{};
      abs_un.sun_family = AF_UNIX;
      int n = snprintf(abs_un.sun_path + 1, sizeof(abs_un.sun_path) - 1,
                       "idroid-socktest-lp-%d", static_cast<int>(getpid()));
      socklen_t alen = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + 1 + n);
      bool bound = bind(listen_s, reinterpret_cast<sockaddr*>(&abs_un), alen) == 0 &&
                   listen(listen_s, 4) == 0;
      check("listening AF_UNIX socket created", bound);
      if (bound) {
        for (int opt : {1, 2, 3, 6}) {
          *P<uint32_t>(kLen) = 76;
          check("listening AF_UNIX SOL_LOCAL returns ENOTCONN",
                call(B_getsockopt, {uint64_t(listen_s), 0, uint64_t(opt), G(kData), G(kLen)}).err ==
                darwin::ENOTCONN_);
        }
      }
      close(listen_s);
    }

    // PROT_READ / PROT_NONE fault handling on optval and optlen.
    const size_t pg = static_cast<size_t>(sysconf(_SC_PAGESIZE));
    void* ro_page = mmap(gmem + (2ull << 20), pg, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (ro_page != MAP_FAILED) {
      uint32_t seed76 = 76;
      memcpy(ro_page, &seed76, sizeof seed76);
      check("mprotect local peer ro page", mprotect(ro_page, pg, PROT_READ) == 0);
      const uint64_t ro_addr = reinterpret_cast<uint64_t>(ro_page);
      *P<uint32_t>(kLen) = 76;
      check("LOCAL_PEERCRED PROT_READ optval returns EFAULT without clobbering optlen",
            call(B_getsockopt, {uint64_t(sp[0]), 0, 1, ro_addr, G(kLen)}).err == darwin::EFAULT_ &&
            *P<uint32_t>(kLen) == 76);
      check("LOCAL_PEERCRED PROT_READ optlen returns EFAULT",
            call(B_getsockopt, {uint64_t(sp[0]), 0, 1, G(kData), ro_addr}).err == darwin::EFAULT_);
      munmap(ro_page, pg);
    }

    // 5. Exited-unreaped guest peer returns ENOTCONN (never ESRCH) on PID/EPID/TOKEN.
    proc::peer_identity_lookup = proc::PeerLookup::kExitedGuest;
    for (int opt : {1, 2, 3, 6}) {
      *P<uint32_t>(kLen) = 76;
      check("exited unreaped peer on raw stream returns ENOTCONN",
            call(B_getsockopt, {uint64_t(sp[0]), 0, uint64_t(opt), G(kData), G(kLen)}).err == darwin::ENOTCONN_);
    }

    // 6. Connection-time immutable LOCAL_PEERCRED on socketpair and stream connect/accept,
    //    surviving privilege drop, peer close, exited-unreaped, and reaped peer states.
    proc::peer_identity_override = false;
    proc::peer_identity_lookup = proc::PeerLookup::kLiveGuest;
    auto write_darwin_un = [&](size_t off, const char* path) -> uint32_t {
      size_t plen = std::min<size_t>(strlen(path), 103);
      uint8_t* p = gmem + off;
      memset(p, 0, 106);
      uint32_t slen = static_cast<uint32_t>(2 + plen + 1);
      p[0] = static_cast<uint8_t>(slen);
      p[1] = 1;  // Darwin AF_UNIX
      memcpy(p + 2, path, plen);
      return slen;
    };
    proc::Cred saved_cred = proc::cred();
    {
      proc::Cred root_cred{};
      root_cred.ruid = root_cred.euid = root_cred.svuid = 0;
      root_cred.rgid = root_cred.egid = root_cred.svgid = 0;
      root_cred.ngroups = 1;
      root_cred.groups[0] = 0;
      proc::cred() = root_cred;

      // 6a. Guest B_socketpair captures root cred, then process drops privileges to UID 501.
      int gsp[2] = {-1, -1};
      auto rsp = call(B_socketpair, {1, SOCK_STREAM, 0, G(kData)});
      if (!rsp.err) memcpy(gsp, gmem + kData, sizeof gsp);
      check("guest B_socketpair stream created", !rsp.err && gsp[0] >= 0 && gsp[1] >= 0);

      proc::cred() = custom.cred;  // drop privileges AFTER socketpair!
      if (gsp[0] >= 0 && gsp[1] >= 0) {
        *P<uint32_t>(kLen) = sizeof(Xucred);
        auto rc = call(B_getsockopt, {uint64_t(gsp[0]), 0, 1, G(kData), G(kLen)});
        Xucred xu_snap{};
        memcpy(&xu_snap, gmem + kData, sizeof xu_snap);
        check("LOCAL_PEERCRED retains connection-time root cred after privilege drop",
              !rc.err && *P<uint32_t>(kLen) == 76 && xu_snap.cr_uid == 0 &&
              xu_snap.cr_ngroups == 1 && xu_snap.cr_groups[0] == 0);
        // Peer socket close: LOCAL_PEERCRED still succeeds, PID/EPID/TOKEN return ENOTCONN.
        trap::net_fd_closed(gsp[1]);
        close(gsp[1]);
        gsp[1] = -1;
        *P<uint32_t>(kLen) = sizeof(Xucred);
        rc = call(B_getsockopt, {uint64_t(gsp[0]), 0, 1, G(kData), G(kLen)});
        memcpy(&xu_snap, gmem + kData, sizeof xu_snap);
        check("LOCAL_PEERCRED survives peer socket close",
              !rc.err && *P<uint32_t>(kLen) == 76 && xu_snap.cr_uid == 0);
        for (int opt : {2, 3, 6}) {
          *P<uint32_t>(kLen) = 32;
          check("stream peer close returns ENOTCONN for PID/EPID/TOKEN",
                call(B_getsockopt, {uint64_t(gsp[0]), 0, uint64_t(opt), G(kData), G(kLen)}).err ==
                darwin::ENOTCONN_);
        }
        trap::net_fd_closed(gsp[0]);
        close(gsp[0]);
      }

      // 6a-2. >256 simultaneously retained endpoints (400 total) must keep their
      //       connection-time credential snapshot across a credential change (zero eviction).
      {
        rlimit rl{};
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur < 768 && rl.rlim_max >= 768) {
          rl.rlim_cur = 768;
          (void)setrlimit(RLIMIT_NOFILE, &rl);
        }
        proc::Cred snap_cred{};
        snap_cred.ruid = snap_cred.euid = snap_cred.svuid = 700;
        snap_cred.rgid = snap_cred.egid = snap_cred.svgid = 701;
        snap_cred.ngroups = 1;
        snap_cred.groups[0] = 701;
        proc::cred() = snap_cred;
        constexpr int kRetainedPairs = 200;  // 400 endpoints > 256
        int retained[kRetainedPairs][2];
        bool all_created = true;
        for (int i = 0; i < kRetainedPairs; ++i) {
          retained[i][0] = retained[i][1] = -1;
          auto r = call(B_socketpair, {1, SOCK_STREAM, 0, G(kData)});
          if (r.err) { all_created = false; break; }
          memcpy(retained[i], gmem + kData, sizeof retained[i]);
        }
        check("created 400 simultaneously retained stream endpoints", all_created);
        proc::cred() = custom.cred;  // change credentials AFTER retaining all 400 endpoints
        bool all_retained = all_created;
        for (int i = 0; i < kRetainedPairs && all_retained; ++i) {
          for (int end = 0; end < 2; ++end) {
            *P<uint32_t>(kLen) = sizeof(Xucred);
            auto rc = call(B_getsockopt, {uint64_t(retained[i][end]), 0, 1, G(kData), G(kLen)});
            Xucred xu{};
            memcpy(&xu, gmem + kData, sizeof xu);
            if (rc.err || *P<uint32_t>(kLen) != 76 || xu.cr_uid != 700 || xu.cr_groups[0] != 701) {
              all_retained = false;
              break;
            }
          }
        }
        check("all 400 simultaneously retained endpoints keep pre-drop cred", all_retained);
        for (int i = 0; i < kRetainedPairs; ++i) {
          for (int end = 0; end < 2; ++end) {
            if (retained[i][end] >= 0) {
              trap::net_fd_closed(retained[i][end]);
              close(retained[i][end]);
            }
          }
        }
      }

      struct MsgHeader {
        uint64_t name;
        uint32_t name_len, pad0;
        iovec* iov;
        int32_t count, pad1;
        uint64_t control;
        uint32_t control_len, flags;
      };
      auto send_rights = [&](int carrier_fd, int pass_fd) {
        gmem[kData] = 'r';
        const uint32_t cmsg[4] = {16, 0xffff /* Darwin SOL_SOCKET */, 1 /* SCM_RIGHTS */,
                                  static_cast<uint32_t>(pass_fd)};
        memcpy(gmem + kData + 16, cmsg, sizeof cmsg);
        *P<iovec>(kPeer) = {gmem + kData, 1};
        *P<MsgHeader>(kLen) = {0, 0, 0, P<iovec>(kPeer), 1, 0, G(kData + 16), sizeof cmsg, 0};
        return call(B_sendmsg, {uint64_t(carrier_fd), G(kLen), 0});
      };
      auto recv_rights = [&](int carrier_fd, uint32_t ctrl_cap, uint32_t dflags, int* out_fd,
                             uint32_t* out_flags) {
        memset(gmem + kData + 16, 0, std::max<uint32_t>(ctrl_cap, 32));
        *P<iovec>(kPeer) = {gmem + kData, 1};
        *P<MsgHeader>(kLen) = {0, 0, 0, P<iovec>(kPeer), 1, 0, G(kData + 16), ctrl_cap, 0};
        auto r = call(B_recvmsg, {uint64_t(carrier_fd), G(kLen), dflags});
        if (out_flags) *out_flags = P<MsgHeader>(kLen)->flags;
        if (out_fd) {
          *out_fd = -1;
          uint32_t clen = P<MsgHeader>(kLen)->control_len;
          if (!r.err && clen >= 16) memcpy(out_fd, gmem + kData + 28, sizeof(int));
        }
        return r;
      };
      auto make_pair = [&](int out[2]) {
        out[0] = out[1] = -1;
        auto r = call(B_socketpair, {1, SOCK_STREAM, 0, G(kData)});
        if (!r.err) memcpy(out, gmem + kData, sizeof(int[2]));
        return !r.err && out[0] >= 0 && out[1] >= 0;
      };

      // 6a-3. SCM_RIGHTS shared endpoint refcounting (same-process, cross-process fork,
      //       sendmsg failure rollback, truncated control drop, and MSG_PEEK).
      {

        // Same-process SCM_RIGHTS transfer.
        proc::cred() = custom.cred;
        int sp_sc[2], carrier[2];
        bool ok_sc = make_pair(sp_sc) && make_pair(carrier);
        check("SCM_RIGHTS test pairs created", ok_sc);
        if (ok_sc) {
          check("SCM_RIGHTS sendmsg succeeded", !send_rights(carrier[0], sp_sc[1]).err);
          trap::net_fd_closed(sp_sc[1]);
          close(sp_sc[1]);
          sp_sc[1] = -1;
          *P<uint32_t>(kLen) = 4;
          check("SCM_RIGHTS peer stays live after sender closes original fd",
                !call(B_getsockopt, {uint64_t(sp_sc[0]), 0, 2, G(kData), G(kLen)}).err &&
                *P<int32_t>(kData) == proc::self_pid());
          int rfd = -1;
          uint32_t rflags = 0;
          check("SCM_RIGHTS recvmsg succeeded", !recv_rights(carrier[1], 32, 0, &rfd, &rflags).err && rfd >= 0);
          if (rfd >= 0) {
            const char ping[4] = {'p', 'i', 'n', 'g'}, pong[4] = {'p', 'o', 'n', 'g'};
            char buf[4] = {};
            check("SCM_RIGHTS transferred socket exchanges data",
                  write(sp_sc[0], ping, 4) == 4 && read(rfd, buf, 4) == 4 &&
                  memcmp(buf, ping, 4) == 0 && write(rfd, pong, 4) == 4 &&
                  read(sp_sc[0], buf, 4) == 4 && memcmp(buf, pong, 4) == 0);
            *P<uint32_t>(kLen) = 4;
            check("SCM_RIGHTS received end LOCAL_PEERPID succeeds",
                  !call(B_getsockopt, {uint64_t(rfd), 0, 2, G(kData), G(kLen)}).err);
            *P<uint32_t>(kLen) = 4;
            check("SCM_RIGHTS peer LOCAL_PEERPID succeeds while receiver holds fd",
                  !call(B_getsockopt, {uint64_t(sp_sc[0]), 0, 2, G(kData), G(kLen)}).err);
            trap::net_fd_closed(rfd);
            close(rfd);
            *P<uint32_t>(kLen) = 4;
            check("SCM_RIGHTS peer returns ENOTCONN after receiver closes fd",
                  call(B_getsockopt, {uint64_t(sp_sc[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_);
            *P<uint32_t>(kLen) = sizeof(Xucred);
            Xucred xu{};
            auto rc = call(B_getsockopt, {uint64_t(sp_sc[0]), 0, 1, G(kData), G(kLen)});
            memcpy(&xu, gmem + kData, sizeof xu);
            check("SCM_RIGHTS peer retains LOCAL_PEERCRED after receiver closes fd",
                  !rc.err && xu.cr_uid == 501);
          }
          trap::net_fd_closed(sp_sc[0]);
          close(sp_sc[0]);
          trap::net_fd_closed(carrier[0]);
          close(carrier[0]);
          trap::net_fd_closed(carrier[1]);
          close(carrier[1]);
        }

        // Cross-process SCM_RIGHTS transfer via fork().
        int sp_xp[2], car_xp[2];
        bool ok_xp = make_pair(sp_xp) && make_pair(car_xp);
        if (ok_xp) {
          check("cross-process SCM_RIGHTS sendmsg succeeded", !send_rights(car_xp[0], sp_xp[1]).err);
          trap::net_fd_closed(sp_xp[1]);
          close(sp_xp[1]);
          sp_xp[1] = -1;
          int done_pipe[2];
          bool dp_ok = pipe(done_pipe) == 0;
          if (dp_ok) {
            trap::necp_before_fork(21);
            pid_t child = fork();
            trap::necp_after_fork(child >= 0, child == 0);
            if (child == 0) {
              proc::tl_guest_pid = 21;
              close(done_pipe[1]);
              trap::net_fd_closed(car_xp[0]);
              close(car_xp[0]);
              trap::net_fd_closed(sp_xp[0]);
              close(sp_xp[0]);
              int crfd = -1;
              auto rr = recv_rights(car_xp[1], 32, 0, &crfd, nullptr);
              if (rr.err || crfd < 0) _exit(2);
              if (write(crfd, "Z", 1) != 1) _exit(3);
              char ack = 0;
              if (read(done_pipe[0], &ack, 1) != 1) _exit(4);
              trap::net_fd_closed(crfd);
              close(crfd);
              trap::net_fd_closed(car_xp[1]);
              close(car_xp[1]);
              _exit(0);
            }
            trap::net_fd_closed(car_xp[1]);
            close(car_xp[1]);
            close(done_pipe[0]);
            if (child > 0) {
              char got = 0;
              check("cross-process SCM_RIGHTS data exchange succeeded",
                    read(sp_xp[0], &got, 1) == 1 && got == 'Z');
              *P<uint32_t>(kLen) = 4;
              check("cross-process SCM_RIGHTS peer stays live before child closes",
                    !call(B_getsockopt, {uint64_t(sp_xp[0]), 0, 2, G(kData), G(kLen)}).err);
              (void)write(done_pipe[1], "k", 1);
              int st = 0;
              while (waitpid(child, &st, 0) < 0 && errno == EINTR) {}
              trap::unix_peer_release_process(21);
              check("cross-process SCM_RIGHTS child exited cleanly",
                    WIFEXITED(st) && WEXITSTATUS(st) == 0);
              *P<uint32_t>(kLen) = 4;
              check("cross-process SCM_RIGHTS peer returns ENOTCONN after child closes",
                    call(B_getsockopt, {uint64_t(sp_xp[0]), 0, 2, G(kData), G(kLen)}).err ==
                    darwin::ENOTCONN_);
            }
            close(done_pipe[1]);
          }
          trap::net_fd_closed(sp_xp[0]);
          close(sp_xp[0]);
          trap::net_fd_closed(car_xp[0]);
          close(car_xp[0]);
        }

        // Failed sendmsg rollback, truncated SCM_RIGHTS drop, and MSG_PEEK ref handling.
        int sp_rb[2];
        int bad_car = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        if (make_pair(sp_rb) && bad_car >= 0) {
          check("failed SCM_RIGHTS sendmsg returns error", send_rights(bad_car, sp_rb[1]).err != 0);
          trap::net_fd_closed(sp_rb[1]);
          close(sp_rb[1]);
          *P<uint32_t>(kLen) = 4;
          check("failed SCM_RIGHTS sendmsg rolls back refcount so peer closes cleanly",
                call(B_getsockopt, {uint64_t(sp_rb[0]), 0, 2, G(kData), G(kLen)}).err ==
                darwin::ENOTCONN_);
          trap::net_fd_closed(sp_rb[0]);
          close(sp_rb[0]);
        }
        if (bad_car >= 0) close(bad_car);

        int sp_tr[2], car_tr[2];
        if (make_pair(sp_tr) && make_pair(car_tr)) {
          check("truncated SCM_RIGHTS sendmsg succeeded", !send_rights(car_tr[0], sp_tr[1]).err);
          trap::net_fd_closed(sp_tr[1]);
          close(sp_tr[1]);
          int tfd = -1;
          uint32_t tflags = 0;
          check("truncated SCM_RIGHTS recvmsg sets MSG_CTRUNC",
                !recv_rights(car_tr[1], 8, 0, &tfd, &tflags).err && (tflags & 0x20u) != 0);
          *P<uint32_t>(kLen) = 4;
          check("truncated SCM_RIGHTS releases in-flight ref",
                call(B_getsockopt, {uint64_t(sp_tr[0]), 0, 2, G(kData), G(kLen)}).err ==
                darwin::ENOTCONN_);
          trap::net_fd_closed(sp_tr[0]);
          close(sp_tr[0]);
          trap::net_fd_closed(car_tr[0]);
          close(car_tr[0]);
          trap::net_fd_closed(car_tr[1]);
          close(car_tr[1]);
        }

        int sp_pk[2], car_pk[2];
        if (make_pair(sp_pk) && make_pair(car_pk)) {
          check("MSG_PEEK SCM_RIGHTS sendmsg succeeded", !send_rights(car_pk[0], sp_pk[1]).err);
          trap::net_fd_closed(sp_pk[1]);
          close(sp_pk[1]);
          int pfd = -1, rfd = -1;
          check("MSG_PEEK SCM_RIGHTS recvmsg succeeded",
                !recv_rights(car_pk[1], 32, 2 /* Darwin MSG_PEEK */, &pfd, nullptr).err && pfd >= 0);
          if (pfd >= 0) { trap::net_fd_closed(pfd); close(pfd); }
          *P<uint32_t>(kLen) = 4;
          check("closing MSG_PEEK SCM_RIGHTS fd keeps peer live",
                !call(B_getsockopt, {uint64_t(sp_pk[0]), 0, 2, G(kData), G(kLen)}).err);
          check("draining SCM_RIGHTS after MSG_PEEK succeeded",
                !recv_rights(car_pk[1], 32, 0, &rfd, nullptr).err && rfd >= 0);
          if (rfd >= 0) { trap::net_fd_closed(rfd); close(rfd); }
          *P<uint32_t>(kLen) = 4;
          check("closing drained SCM_RIGHTS fd marks peer closed",
                call(B_getsockopt, {uint64_t(sp_pk[0]), 0, 2, G(kData), G(kLen)}).err ==
                darwin::ENOTCONN_);
          trap::net_fd_closed(sp_pk[0]);
          close(sp_pk[0]);
          trap::net_fd_closed(car_pk[0]);
          close(car_pk[0]);
          trap::net_fd_closed(car_pk[1]);
          close(car_pk[1]);
        }

        // control_room == 0 with queued SCM_RIGHTS: must still release in-flight ref and set MSG_CTRUNC.
        {
          auto st0 = trap::unix_peer_debug_stats();
          int sp_z[2], car_z[2];
          if (make_pair(sp_z) && make_pair(car_z)) {
            check("control_room==0 SCM_RIGHTS sendmsg succeeded", !send_rights(car_z[0], sp_z[1]).err);
            trap::net_fd_closed(sp_z[1]);
            close(sp_z[1]);
            int dummy = -1;
            uint32_t zflags = 0;
            auto rz = recv_rights(car_z[1], 0, 0, &dummy, &zflags);
            check("control_room==0 SCM_RIGHTS recvmsg sets MSG_CTRUNC",
                  !rz.err && (zflags & 0x20u) != 0);
            *P<uint32_t>(kLen) = 4;
            check("control_room==0 SCM_RIGHTS releases in-flight ref",
                  call(B_getsockopt, {uint64_t(sp_z[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_);
            trap::net_fd_closed(sp_z[0]);
            close(sp_z[0]);
            trap::net_fd_closed(car_z[0]);
            close(car_z[0]);
            trap::net_fd_closed(car_z[1]);
            close(car_z[1]);
          }
          auto st1 = trap::unix_peer_debug_stats();
          check("control_room==0 SCM_RIGHTS leaks zero table slots",
                st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes && st1.in_flight_rights == 0);
        }

        // >60 fds (65 fds) sent via SCM_RIGHTS and received with a 16-byte guest control buffer:
        // kernel buffer must hold all SCM_MAX_FD descriptors so excess fds 61..65 never leak refs.
        {
          auto st0 = trap::unix_peer_debug_stats();
          int sp_many[2], car_many[2];
          if (make_pair(sp_many) && make_pair(car_many)) {
            constexpr int kMany = 65;
            gmem[kData] = 'M';
            uint32_t clen = static_cast<uint32_t>(12 + kMany * 4);
            uint32_t hdr[3] = {clen, 0xffff, 1};
            memcpy(gmem + kData + 16, hdr, sizeof hdr);
            for (int i = 0; i < kMany; ++i) {
              int f = sp_many[1];
              memcpy(gmem + kData + 28 + i * 4, &f, sizeof f);
            }
            *P<iovec>(kPeer) = {gmem + kData, 1};
            *P<MsgHeader>(kLen) = {0, 0, 0, P<iovec>(kPeer), 1, 0, G(kData + 16), clen, 0};
            auto sr = call(B_sendmsg, {uint64_t(car_many[0]), G(kLen), 0});
            check("65-fd SCM_RIGHTS sendmsg succeeded", !sr.err);
            trap::net_fd_closed(sp_many[1]);
            close(sp_many[1]);
            int got_fd = -1;
            uint32_t mflags = 0;
            auto rr = recv_rights(car_many[1], 16, 0, &got_fd, &mflags);
            check("65-fd SCM_RIGHTS small-buffer recvmsg sets MSG_CTRUNC and returns 1 fd",
                  !rr.err && (mflags & 0x20u) != 0 && got_fd >= 0);
            if (got_fd >= 0) {
              *P<uint32_t>(kLen) = 4;
              check("65-fd SCM_RIGHTS peer stays live while 1 received fd remains open",
                    !call(B_getsockopt, {uint64_t(sp_many[0]), 0, 2, G(kData), G(kLen)}).err);
              trap::net_fd_closed(got_fd);
              close(got_fd);
            }
            *P<uint32_t>(kLen) = 4;
            check("65-fd SCM_RIGHTS peer returns ENOTCONN after closing the 1 received fd",
                  call(B_getsockopt, {uint64_t(sp_many[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_);
            trap::net_fd_closed(sp_many[0]);
            close(sp_many[0]);
            trap::net_fd_closed(car_many[0]);
            close(car_many[0]);
            trap::net_fd_closed(car_many[1]);
            close(car_many[1]);
          }
          auto st1 = trap::unix_peer_debug_stats();
          check("65-fd SCM_RIGHTS leaks zero refs or table slots",
                st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes && st1.in_flight_rights == 0);
        }

        // B_recvfrom discarding queued SCM_RIGHTS and closing carrier with unread SCM_RIGHTS.
        {
          auto st0 = trap::unix_peer_debug_stats();
          int sp_rf[2], car_rf[2];
          if (make_pair(sp_rf) && make_pair(car_rf)) {
            check("recvfrom-discard SCM_RIGHTS sendmsg succeeded", !send_rights(car_rf[0], sp_rf[1]).err);
            trap::net_fd_closed(sp_rf[1]);
            close(sp_rf[1]);
            *P<uint32_t>(kLen) = 0;
            auto rf = call(B_recvfrom, {uint64_t(car_rf[1]), G(kData), 1, 0, 0, 0});
            check("B_recvfrom discarded queued SCM_RIGHTS cleanly", !rf.err && rf.v0 == 1);
            *P<uint32_t>(kLen) = 4;
            check("B_recvfrom discard released in-flight ref",
                  call(B_getsockopt, {uint64_t(sp_rf[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_);
            trap::net_fd_closed(sp_rf[0]);
            close(sp_rf[0]);
            trap::net_fd_closed(car_rf[0]);
            close(car_rf[0]);
            trap::net_fd_closed(car_rf[1]);
            close(car_rf[1]);
          }
          int sp_cl[2], car_cl[2];
          if (make_pair(sp_cl) && make_pair(car_cl)) {
            check("carrier-close SCM_RIGHTS sendmsg succeeded", !send_rights(car_cl[0], sp_cl[1]).err);
            trap::net_fd_closed(sp_cl[1]);
            close(sp_cl[1]);
            trap::net_fd_closed(car_cl[1]);
            close(car_cl[1]);
            *P<uint32_t>(kLen) = 4;
            check("closing carrier with unread SCM_RIGHTS releases in-flight ref",
                  call(B_getsockopt, {uint64_t(sp_cl[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_);
            trap::net_fd_closed(sp_cl[0]);
            close(sp_cl[0]);
            trap::net_fd_closed(car_cl[0]);
            close(car_cl[0]);
          }
          auto st1 = trap::unix_peer_debug_stats();
          check("recvfrom-discard and carrier-close leak zero refs",
                st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes && st1.in_flight_rights == 0);
        }

        // necp_reset(Exec) preserves fileport::owned private FD_CLOEXEC duplicates.
        {
          auto st0 = trap::unix_peer_debug_stats();
          int sp_fp[2];
          if (make_pair(sp_fp)) {
            int fp_copy = fcntl(sp_fp[1], F_DUPFD_CLOEXEC, 0);
            int orig_fl = fcntl(sp_fp[1], F_GETFD);
            if (orig_fl >= 0) fcntl(sp_fp[1], F_SETFD, orig_fl | FD_CLOEXEC);
            if (fp_copy >= 0) trap::necp_duplicated(sp_fp[1], fp_copy, true, true);
            trap::necp_reset(trap::NecpReset::Exec);
            *P<uint32_t>(kLen) = 4;
            check("necp_reset(Exec) preserves fileport::owned SocketMeta ref",
                  fp_copy >= 0 &&
                  !call(B_getsockopt, {uint64_t(sp_fp[0]), 0, 2, G(kData), G(kLen)}).err);
            if (fp_copy >= 0) { trap::net_fd_closed(fp_copy); close(fp_copy); }
            *P<uint32_t>(kLen) = 4;
            check("closing fileport::owned duplicate after Exec marks peer closed",
                  call(B_getsockopt, {uint64_t(sp_fp[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_);
            // sp_fp[1] was cleared from g_fd_meta by Exec; close host fd cleanly.
            close(sp_fp[1]);
            trap::net_fd_closed(sp_fp[0]);
            close(sp_fp[0]);
          }
          auto st1 = trap::unix_peer_debug_stats();
          check("fileport Exec preservation leaks zero table slots",
                st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes);
        }

        // Process exit without explicit close() releases all owned UnixPeerTable refs (keyed by
        // monotonic guest PID, never reusable host PID).
        {
          auto st0 = trap::unix_peer_debug_stats();
          int ready[2];
          if (pipe(ready) == 0) {
            trap::necp_before_fork(22);
            pid_t ch = fork();
            trap::necp_after_fork(ch >= 0, ch == 0);
            if (ch == 0) {
              proc::tl_guest_pid = 22;
              close(ready[0]);
              int csp[2];
              if (!make_pair(csp)) _exit(2);
              (void)write(ready[1], "x", 1);
              _exit(0);  // intentionally exit WITHOUT closing csp[0] / csp[1]
            }
            close(ready[1]);
            if (ch > 0) {
              char b = 0;
              (void)read(ready[0], &b, 1);
              int st = 0;
              while (waitpid(ch, &st, 0) < 0 && errno == EINTR) {}
              trap::unix_peer_release_process(22);
              auto st1 = trap::unix_peer_debug_stats();
              check("unix_peer_release_process reclaims all unclosed child refs",
                    WIFEXITED(st) && WEXITSTATUS(st) == 0 &&
                    st1.bound == st0.bound && st1.conn == st0.conn &&
                    st1.ref_nodes == st0.ref_nodes && st1.owners == st0.owners);
            }
            close(ready[0]);
          }
        }

        // Untracked external carrier sending a guest socket must NOT bump in_flight_rights, and
        // unix_fd_has_in_flight_rights() must stay false for idle / non-tracked fds.
        {
          auto st0 = trap::unix_peer_debug_stats();
          int sp_ext[2], ext_car[2], idle_sp[2];
          if (make_pair(sp_ext) && make_pair(idle_sp) &&
              socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ext_car) == 0) {
            check("untracked external carrier sendmsg succeeded",
                  !send_rights(ext_car[0], sp_ext[1]).err);
            auto st_mid = trap::unix_peer_debug_stats();
            check("untracked external carrier does not bump in_flight_rights",
                  st_mid.in_flight_rights == st0.in_flight_rights);
            int dummy = -1;
            (void)recv_rights(ext_car[1], 32, 0, &dummy, nullptr);
            if (dummy >= 0) { trap::net_fd_closed(dummy); close(dummy); }
            close(ext_car[0]);
            close(ext_car[1]);
            trap::net_fd_closed(sp_ext[0]);
            close(sp_ext[0]);
            trap::net_fd_closed(sp_ext[1]);
            close(sp_ext[1]);
            // Verify per-fd gate stays false on idle sockets and non-socket fds while another
            // tracked carrier has queued SCM_RIGHTS.
            int sp_q[2], car_q[2], pipe_fd[2];
            if (make_pair(sp_q) && make_pair(car_q) && pipe(pipe_fd) == 0) {
              check("queued rights sendmsg for per-fd gate check succeeded",
                    !send_rights(car_q[0], sp_q[1]).err);
              check("unix_fd_has_in_flight_rights true only on carrier with queued rights",
                    trap::unix_fd_has_in_flight_rights(car_q[1]) &&
                    !trap::unix_fd_has_in_flight_rights(car_q[0]) &&
                    !trap::unix_fd_has_in_flight_rights(idle_sp[0]) &&
                    !trap::unix_fd_has_in_flight_rights(pipe_fd[0]));
              trap::net_fd_closed(sp_q[1]);
              close(sp_q[1]);
              trap::net_fd_closed(car_q[1]);
              close(car_q[1]);
              auto st_after = trap::unix_peer_debug_stats();
              check("closing carrier clears in_flight_rights immediately",
                    st_after.in_flight_rights == st0.in_flight_rights);
              trap::net_fd_closed(sp_q[0]);
              close(sp_q[0]);
              trap::net_fd_closed(car_q[0]);
              close(car_q[0]);
              close(pipe_fd[0]);
              close(pipe_fd[1]);
            }
            trap::net_fd_closed(idle_sp[0]);
            close(idle_sp[0]);
            trap::net_fd_closed(idle_sp[1]);
            close(idle_sp[1]);
          }
        }

        // >256 KB stream data + SCM_RIGHTS: configure buffers, keep send nonblocking so it never
        // hangs on hosts with capped wmem_max, coordinate draining in mode 1 so >256 KB flows
        // through unix_read_discard_rights, and check table counts after closing all endpoints.
        for (int mode = 0; mode < 2; ++mode) {
          auto st0 = trap::unix_peer_debug_stats();
          int sp_big[2], car_big[2];
          if (make_pair(sp_big) && make_pair(car_big)) {
            constexpr size_t kBulk = 300 * 1024;
            int big_buf = 512 * 1024;
            (void)setsockopt(car_big[0], SOL_SOCKET, SO_SNDBUF, &big_buf, sizeof big_buf);
            (void)setsockopt(car_big[1], SOL_SOCKET, SO_RCVBUF, &big_buf, sizeof big_buf);
            int fl0 = fcntl(car_big[0], F_GETFL);
            int fl1 = fcntl(car_big[1], F_GETFL);
            if (fl0 >= 0) fcntl(car_big[0], F_SETFL, fl0 | O_NONBLOCK);
            if (fl1 >= 0) fcntl(car_big[1], F_SETFL, fl1 | O_NONBLOCK);
            std::vector<char> bulk(kBulk, 'B');
            std::vector<char> rx(16384);
            size_t written = 0;
            size_t drained = 0;
            while (written < kBulk) {
              ssize_t w = write(car_big[0], bulk.data() + written, kBulk - written);
              if (w > 0) {
                written += static_cast<size_t>(w);
                continue;
              }
              if (w < 0 && errno == EINTR) continue;
              if (mode == 0) break;  // keep queued data without reader up to socket capacity
              if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                iovec iov{rx.data(), rx.size()};
                ssize_t nr = trap::unix_read_discard_rights(car_big[1], &iov, 1);
                if (nr > 0) {
                  drained += static_cast<size_t>(nr);
                  continue;
                }
              }
              break;
            }
            bool sent = false;
            for (int tries = 0; tries < 64 && !sent; ++tries) {
              auto sr = send_rights(car_big[0], sp_big[1]);
              if (!sr.err) {
                sent = true;
                break;
              }
              if (sr.err != darwin::EAGAIN_) break;
              iovec iov{rx.data(), 4096};
              ssize_t nr = trap::unix_read_discard_rights(car_big[1], &iov, 1);
              if (nr > 0) drained += static_cast<size_t>(nr);
              else break;
            }
            check("large stream + SCM_RIGHTS sendmsg succeeded",
                  sent && (mode == 0 ? written > 0 : written == kBulk));
            trap::net_fd_closed(sp_big[1]);
            close(sp_big[1]);
            const auto st_queued = trap::unix_peer_debug_stats();
            check("large stream queued SCM_RIGHTS holds in_flight_rights",
                  sent && st_queued.in_flight_rights == st0.in_flight_rights + 1);
            if (mode == 1) {
              for (int polls = 0;
                   polls < 200 && drained < written + 1 &&
                   trap::unix_fd_has_in_flight_rights(car_big[1]);
                   ++polls) {
                iovec iov{rx.data(), rx.size()};
                ssize_t nr = trap::unix_read_discard_rights(car_big[1], &iov, 1);
                if (nr > 0) {
                  drained += static_cast<size_t>(nr);
                  continue;
                }
                if (nr < 0 && errno == EINTR) continue;
                if (nr < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                  pollfd pfd{car_big[1], POLLIN, 0};
                  if (poll(&pfd, 1, 50) <= 0) break;
                  continue;
                }
                break;
              }
            }
            trap::net_fd_closed(car_big[1]);
            close(car_big[1]);
            *P<uint32_t>(kLen) = 4;
            const bool peer_closed =
                call(B_getsockopt, {uint64_t(sp_big[0]), 0, 2, G(kData), G(kLen)}).err ==
                darwin::ENOTCONN_;
            const auto st_mid = trap::unix_peer_debug_stats();
            trap::net_fd_closed(sp_big[0]);
            close(sp_big[0]);
            trap::net_fd_closed(car_big[0]);
            close(car_big[0]);
            const auto st1 = trap::unix_peer_debug_stats();
            check(mode == 0
                      ? "large stream carrier-close releases in_flight_rights and table slots"
                      : ">256 KB stream read-discard releases in_flight_rights and table slots",
                  peer_closed && (mode == 0 || drained >= kBulk) &&
                  st_mid.in_flight_rights == st0.in_flight_rights &&
                  st1.in_flight_rights == st0.in_flight_rights && st1.conn == st0.conn &&
                  st1.ref_nodes == st0.ref_nodes);
          }
        }

        // Exact NetFdRef matching for fileport::copy(): matching ref adopts peer identity,
        // mismatched seq with identical (dev, ino) is rejected (no inode-reuse collision),
        // while live untracked-socket SO_PEERCRED fallback remains intact.
        {
          auto st0 = trap::unix_peer_debug_stats();
          int sp_ref[2];
          if (make_pair(sp_ref)) {
            trap::NetFdRef ref{};
            trap::net_fd_export_ref(sp_ref[1], &ref);
            int dup_ok = fcntl(sp_ref[1], F_DUPFD_CLOEXEC, 0);
            int dup_bad = fcntl(sp_ref[1], F_DUPFD_CLOEXEC, 0);
            if (dup_ok >= 0 && dup_bad >= 0) {
              trap::net_fd_received(dup_ok, &ref);
              trap::NetFdRef ok_exported{};
              trap::net_fd_export_ref(dup_ok, &ok_exported);
              *P<uint32_t>(kLen) = 4;
              check("net_fd_received with matching NetFdRef preserves peer identity",
                    ok_exported.conn_seq == ref.conn_seq &&
                    ok_exported.bound_seq == ref.bound_seq &&
                    !call(B_getsockopt, {uint64_t(dup_ok), 0, 2, G(kData), G(kLen)}).err &&
                    *P<int32_t>(kData) == proc::self_pid());
              const auto st_before_bad = trap::unix_peer_debug_stats();
              trap::NetFdRef stale = ref;
              stale.conn_seq += 1;
              trap::net_fd_received(dup_bad, &stale);
              trap::NetFdRef bad_exported{};
              trap::net_fd_export_ref(dup_bad, &bad_exported);
              const auto st_after_bad = trap::unix_peer_debug_stats();
              *P<uint32_t>(kLen) = 4;
              const bool fallback_live =
                  !call(B_getsockopt, {uint64_t(dup_bad), 0, 2, G(kData), G(kLen)}).err &&
                  *P<int32_t>(kData) == proc::self_pid();
              trap::net_fd_closed(sp_ref[1]);
              close(sp_ref[1]);
              sp_ref[1] = -1;
              trap::net_fd_closed(dup_ok);
              close(dup_ok);
              dup_ok = -1;
              *P<uint32_t>(kLen) = 4;
              const bool bad_not_owned =
                  call(B_getsockopt, {uint64_t(sp_ref[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_;
              check("net_fd_received rejects mismatched NetFdRef seq on same inode",
                    bad_exported.bound_seq == 0 && bad_exported.conn_seq == 0 &&
                    st_after_bad.conn == st_before_bad.conn &&
                    st_after_bad.ref_nodes == st_before_bad.ref_nodes &&
                    bad_not_owned);
              check("live untracked-socket SO_PEERCRED fallback still resolves LOCAL_PEERPID",
                    fallback_live);
              trap::net_fd_closed(dup_bad);
              close(dup_bad);
              if (dup_ok >= 0) { trap::net_fd_closed(dup_ok); close(dup_ok); }
            }
            trap::net_fd_closed(sp_ref[0]);
            close(sp_ref[0]);
            if (sp_ref[1] >= 0) { trap::net_fd_closed(sp_ref[1]); close(sp_ref[1]); }
          }
          auto st1 = trap::unix_peer_debug_stats();
          check("NetFdRef export/receive leaks zero table slots",
                st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes);
        }

        // Parent release (simulating SIGKILL before child finishes necp_after_fork) must not
        // drop pre-bumped refs owned by child's monotonic guest PID. Use an explicit completion
        // pipe from the grandchild instead of waitpid (socktest is not a subreaper).
        {
          auto st0 = trap::unix_peer_debug_stats();
          int go_p[2], done_p[2], sub_done_p[2];
          if (pipe(go_p) == 0 && pipe(done_p) == 0 && pipe(sub_done_p) == 0) {
            pid_t sub_parent = fork();
            if (sub_parent == 0) {
              close(go_p[1]);
              close(done_p[0]);
              close(sub_done_p[0]);
              proc::tl_guest_pid = 30;
              int ssp[2];
              if (!make_pair(ssp)) _exit(2);
              trap::necp_before_fork(31);
              pid_t sub_child = fork();
              if (sub_child == 0) {
                char ch_go = 0;
                if (read(go_p[0], &ch_go, 1) != 1) _exit(3);
                close(go_p[0]);
                close(done_p[1]);
                proc::tl_guest_pid = 31;
                trap::necp_after_fork(true, true);
                char status_ch = 'O';
                trap::NetFdRef r0{};
                trap::net_fd_export_ref(ssp[0], &r0);
                *P<uint32_t>(kLen) = sizeof(Xucred);
                auto c1 = call(B_getsockopt, {uint64_t(ssp[0]), 0, 1, G(kData), G(kLen)});
                Xucred xu_ch{};
                memcpy(&xu_ch, gmem + kData, sizeof xu_ch);
                if (!r0.conn_seq || c1.err || xu_ch.cr_uid != custom.cred.euid) status_ch = '1';
                trap::net_fd_closed(ssp[1]);
                close(ssp[1]);
                *P<uint32_t>(kLen) = 4;
                auto p_after = call(B_getsockopt, {uint64_t(ssp[0]), 0, 2, G(kData), G(kLen)});
                if (p_after.err != darwin::ENOTCONN_ && status_ch == 'O') status_ch = '2';
                *P<uint32_t>(kLen) = sizeof(Xucred);
                auto c2 = call(B_getsockopt, {uint64_t(ssp[0]), 0, 1, G(kData), G(kLen)});
                if (c2.err && status_ch == 'O') status_ch = '3';
                trap::net_fd_closed(ssp[0]);
                close(ssp[0]);
                (void)write(sub_done_p[1], &status_ch, 1);
                close(sub_done_p[1]);
                _exit(status_ch == 'O' ? 0 : 5);
              }
              close(sub_done_p[1]);
              trap::necp_after_fork(sub_child >= 0, false);
              if (sub_child < 0) _exit(4);
              // Sub-parent exits without closing ssp, simulating SIGKILL before child finishes.
              char pid_buf[sizeof(pid_t)];
              memcpy(pid_buf, &sub_child, sizeof(pid_t));
              (void)write(done_p[1], pid_buf, sizeof(pid_t));
              _exit(0);
            }
            close(go_p[0]);
            close(done_p[1]);
            close(sub_done_p[1]);
            if (sub_parent > 0) {
              pid_t sub_child = -1;
              bool got_pid = read(done_p[0], &sub_child, sizeof(pid_t)) == sizeof(pid_t);
              int pst = 0;
              while (waitpid(sub_parent, &pst, 0) < 0 && errno == EINTR) {}
              trap::unix_peer_release_process(30);
              const auto st_mid = trap::unix_peer_debug_stats();
              const bool child_kept_refs = got_pid && sub_child > 0 &&
                                           st_mid.conn == st0.conn + 2;
              (void)write(go_p[1], "g", 1);
              char child_res = 0;
              const bool got_res = read(sub_done_p[0], &child_res, 1) == 1;
              char eof_buf = 0;
              const bool got_eof = read(sub_done_p[0], &eof_buf, 1) == 0;
              trap::unix_peer_release_process(31);
              const auto st1 = trap::unix_peer_debug_stats();
              check("parent release before child necp_after_fork preserves child refs",
                    child_kept_refs && got_res && child_res == 'O' && got_eof &&
                    st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes &&
                    st1.owners == st0.owners);
            }
            close(go_p[1]);
            close(done_p[0]);
            close(sub_done_p[0]);
          }
        }

        // Blocked read/recvfrom/recvmsg (with empty queue at entry) must still use the
        // control-message-aware receive path and release newly arriving SCM_RIGHTS refs.
        {
          constexpr size_t kRxLen = 4096, kRxPeer = 4608, kRxData = 5120;
          for (int mode = 0; mode < 3; ++mode) {
            const auto st0 = trap::unix_peer_debug_stats();
            int sp_blk[2], car_blk[2], pfd[2];
            if (make_pair(sp_blk) && make_pair(car_blk) && pipe(pfd) == 0) {
              if (mode == 0) {
                check("unix_fd_can_receive_rights true for tracked Unix carrier, false for pipe",
                      trap::unix_fd_can_receive_rights(car_blk[1]) &&
                      !trap::unix_fd_can_receive_rights(pfd[0]));
              }
              std::atomic<bool> rx_started{false};
              ssize_t rx_n = -1;
              int rx_err = 0;
              std::thread rx_t([&] {
                rx_started.store(true, std::memory_order_release);
                if (mode == 0) {
                  char b = 0;
                  iovec iov{&b, 1};
                  rx_n = trap::unix_read_discard_rights(car_blk[1], &iov, 1);
                  if (rx_n < 0) rx_err = errno;
                } else if (mode == 1) {
                  auto rr = call(B_recvfrom, {uint64_t(car_blk[1]), G(kRxData), 1, 0, 0, 0});
                  rx_err = rr.err;
                  rx_n = rr.err ? -1 : static_cast<ssize_t>(rr.v0);
                } else {
                  *P<iovec>(kRxPeer) = {gmem + kRxData, 1};
                  *P<MsgHeader>(kRxLen) = {0, 0, 0, P<iovec>(kRxPeer), 1, 0, 0, 0, 0};
                  auto rr = call(B_recvmsg, {uint64_t(car_blk[1]), G(kRxLen), 0});
                  rx_err = rr.err;
                  rx_n = rr.err ? -1 : static_cast<ssize_t>(rr.v0);
                }
              });
              while (!rx_started.load(std::memory_order_acquire)) std::this_thread::yield();
              std::this_thread::sleep_for(std::chrono::milliseconds(30));
              const bool sent_ok = !send_rights(car_blk[0], sp_blk[1]).err;
              trap::net_fd_closed(sp_blk[1]);
              close(sp_blk[1]);
              rx_t.join();
              *P<uint32_t>(kLen) = 4;
              const bool peer_closed =
                  call(B_getsockopt, {uint64_t(sp_blk[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_;
              trap::net_fd_closed(sp_blk[0]);
              close(sp_blk[0]);
              trap::net_fd_closed(car_blk[0]);
              close(car_blk[0]);
              trap::net_fd_closed(car_blk[1]);
              close(car_blk[1]);
              close(pfd[0]);
              close(pfd[1]);
              const auto st1 = trap::unix_peer_debug_stats();
              const char* label =
                  mode == 0 ? "blocked read-discard releases arriving SCM_RIGHTS ref"
                  : mode == 1 ? "blocked B_recvfrom releases arriving SCM_RIGHTS ref"
                              : "blocked B_recvmsg (no cbuf) releases arriving SCM_RIGHTS ref";
              check(label, sent_ok && rx_err == 0 && rx_n == 1 && peer_closed &&
                           st1.in_flight_rights == st0.in_flight_rights &&
                           st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes);
            }
          }
        }

        // Concurrent fork() while a rights-bearing sendmsg() is in flight (after UnixRightsGuard
        // created temporary pinned duplicates and released g_meta_lock): child must close every
        // inherited pin so parent's pipe reader observes EOF while child is still alive.
        {
          static std::mutex pin_mu;
          static std::condition_variable pin_cv;
          static bool pin_entered = false, pin_release = false;
          pin_entered = false;
          pin_release = false;
          int car_fk[2], eof_p[2], go_ch[2];
          if (make_pair(car_fk) && pipe(eof_p) == 0 && pipe(go_ch) == 0) {
            hook_sendmsg_fd.store(car_fk[0], std::memory_order_release);
            sendmsg_pre_hook = [](int) {
              std::unique_lock<std::mutex> lk(pin_mu);
              pin_entered = true;
              pin_cv.notify_all();
              pin_cv.wait(lk, [] { return pin_release; });
            };
            int send_err = -1;
            std::thread st([&] { send_err = send_rights(car_fk[0], eof_p[1]).err; });
            {
              std::unique_lock<std::mutex> lk(pin_mu);
              pin_cv.wait(lk, [] { return pin_entered; });
            }
            trap::necp_before_fork(50);
            pid_t ch = fork();
            if (ch == 0) {
              proc::tl_guest_pid = 50;
              trap::necp_after_fork(true, true);
              close(eof_p[0]);
              close(eof_p[1]);
              close(car_fk[0]);
              close(car_fk[1]);
              close(go_ch[1]);
              char b = 0;
              (void)read(go_ch[0], &b, 1);
              close(go_ch[0]);
              _exit(0);
            }
            trap::necp_after_fork(ch >= 0, false);
            close(go_ch[0]);
            {
              std::lock_guard<std::mutex> lk(pin_mu);
              pin_release = true;
              pin_cv.notify_all();
            }
            st.join();
            hook_sendmsg_fd.store(-1, std::memory_order_release);
            sendmsg_pre_hook = nullptr;
            close(eof_p[1]);
            int rfd = -1;
            (void)recv_rights(car_fk[1], 32, 0, &rfd, nullptr);
            if (rfd >= 0) close(rfd);
            pollfd epfd{eof_p[0], POLLIN, 0};
            char eb = 0;
            const bool saw_eof =
                (ch > 0 && poll(&epfd, 1, 500) > 0 && read(eof_p[0], &eb, 1) == 0);
            (void)write(go_ch[1], "x", 1);
            close(go_ch[1]);
            int cst = 0;
            if (ch > 0) while (waitpid(ch, &cst, 0) < 0 && errno == EINTR) {}
            trap::unix_peer_release_process(50);
            close(eof_p[0]);
            trap::net_fd_closed(car_fk[0]);
            close(car_fk[0]);
            trap::net_fd_closed(car_fk[1]);
            close(car_fk[1]);
            check("concurrent fork closes temporary SCM_RIGHTS duplicates in child",
                  ch > 0 && send_err == 0 && saw_eof && WIFEXITED(cst) && WEXITSTATUS(cst) == 0);
          }
        }

        // Plain fork() with an endpoint held exclusively by a private fileport::owned duplicate
        // must not retain refs in the child.
        {
          const auto st0 = trap::unix_peer_debug_stats();
          int sp_fpf[2], go_fpf[2];
          if (make_pair(sp_fpf) && pipe(go_fpf) == 0) {
            int fp_copy = fcntl(sp_fpf[1], F_DUPFD_CLOEXEC, 0);
            if (fp_copy >= 0) trap::necp_duplicated(sp_fpf[1], fp_copy, true, true);
            trap::net_fd_closed(sp_fpf[1]);
            close(sp_fpf[1]);
            trap::necp_before_fork(0);
            pid_t ch = fork();
            if (ch == 0) {
              proc::tl_guest_pid = 51;
              trap::necp_after_fork(true, true);
              close(go_fpf[1]);
              close(sp_fpf[0]);
              if (fp_copy >= 0) close(fp_copy);  // mirrors fileport::after_fork(true)
              char b = 0;
              (void)read(go_fpf[0], &b, 1);
              close(go_fpf[0]);
              _exit(0);
            }
            trap::necp_after_fork(ch >= 0, false);
            close(go_fpf[0]);
            if (ch > 0) {
              if (fp_copy >= 0) { trap::net_fd_closed(fp_copy); close(fp_copy); }
              const auto st_mid = trap::unix_peer_debug_stats();
              *P<uint32_t>(kLen) = 4;
              const bool peer_closed =
                  call(B_getsockopt, {uint64_t(sp_fpf[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_;
              check("plain fork child holds no ref for private fileport-only endpoint",
                    peer_closed && st_mid.conn == st0.conn + 1);
              (void)write(go_fpf[1], "x", 1);
              int cst = 0;
              while (waitpid(ch, &cst, 0) < 0 && errno == EINTR) {}
              trap::unix_peer_release_process(51);
              check("plain fork fileport-only child exited cleanly",
                    WIFEXITED(cst) && WEXITSTATUS(cst) == 0);
            }
            close(go_fpf[1]);
            trap::net_fd_closed(sp_fpf[0]);
            close(sp_fpf[0]);
          }
          const auto st1 = trap::unix_peer_debug_stats();
          check("plain fork fileport-only endpoint leaks zero table slots",
                st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes &&
                st1.owners == st0.owners);
        }
      }

      // 6b. Guest bind/listen/connect/accept + external live host peer (mac-input.c ESRCH contract)
      //     + pathname SOCK_DGRAM bind/connect/reconnect/disconnect/rebind/close + Conn reclamation.
      const char* tmp = getenv("TMPDIR");
      if (!tmp || !*tmp || strlen(tmp) > 64)
        tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
      char lp_dir[96];
      snprintf(lp_dir, sizeof lp_dir, "%s/idroid-lp-XXXXXX", tmp);
      const bool lp_dir_ok = (mkdtemp(lp_dir) != nullptr);
      check("local peer temp directory created", lp_dir_ok);
      if (lp_dir_ok && !can_bind_unix_pathname(lp_dir, "local peer pathname socket probe")) {
        rmdir(lp_dir);
      } else if (lp_dir_ok) {
        char spath[128], spath2[128], dpath1[128], dpath2[128], dpath_race[128];
        snprintf(spath, sizeof spath, "%s/s.sock", lp_dir);
        snprintf(spath2, sizeof spath2, "%s/s2.sock", lp_dir);
        snprintf(dpath1, sizeof dpath1, "%s/d1.sock", lp_dir);
        snprintf(dpath2, sizeof dpath2, "%s/d2.sock", lp_dir);
        snprintf(dpath_race, sizeof dpath_race, "%s/dr.sock", lp_dir);

        // Stream listener bound as root.
        proc::cred() = root_cred;
        int srv = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
        uint32_t slen = write_darwin_un(kAddr, spath);
        bool srv_ok = srv >= 0 && !call(B_bind, {uint64_t(srv), G(kAddr), slen}).err &&
                      !call(B_listen, {uint64_t(srv), 4}).err;
        check("guest stream listener created for peer identity", srv_ok);

        if (srv_ok) {
          // Guest client connects as root, then drops privileges before accept/query.
          int cli = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
          bool cli_ok = cli >= 0 && !call(B_connect, {uint64_t(cli), G(kAddr), slen}).err;
          proc::cred() = custom.cred;  // drop privileges after connect!
          auto acc_r = cli_ok ? call(B_accept, {uint64_t(srv), 0, 0}) : trap::Sys::fail(darwin::EINVAL_);
          int acc = acc_r.err ? -1 : static_cast<int>(acc_r.v0);
          check("guest stream connect/accept succeeded", cli_ok && acc >= 0);
          if (acc >= 0) {
            // Churn >300 short-lived socketpairs to verify unforked Conn reclamation never
            // evicts our live accepted stream socket's connection-time root xucred.
            bool churn_ok = true;
            for (int iter = 0; iter < 160; ++iter) {
              auto r = call(B_socketpair, {1, SOCK_STREAM, 0, G(kData)});
              if (r.err) { churn_ok = false; break; }
              int tmp_pair[2] = {-1, -1};
              memcpy(tmp_pair, gmem + kData, sizeof tmp_pair);
              trap::net_fd_closed(tmp_pair[0]);
              close(tmp_pair[0]);
              trap::net_fd_closed(tmp_pair[1]);
              close(tmp_pair[1]);
            }
            check("320 short-lived socketpair endpoints reclaimed cleanly", churn_ok);

            *P<uint32_t>(kLen) = sizeof(Xucred);
            auto rc = call(B_getsockopt, {uint64_t(acc), 0, 1, G(kData), G(kLen)});
            Xucred xu_acc{};
            memcpy(&xu_acc, gmem + kData, sizeof xu_acc);
            check("accepted stream LOCAL_PEERCRED retains pre-drop root cred after churn",
                  !rc.err && *P<uint32_t>(kLen) == 76 && xu_acc.cr_uid == 0 && xu_acc.cr_ngroups == 1);

            // Peer shutdown(SHUT_RDWR) keeps LOCAL_PEERPID working; subsequent close returns ENOTCONN.
            check("peer shutdown(SHUT_RDWR) succeeds",
                  !call(B_shutdown, {uint64_t(cli), SHUT_RDWR}).err);
            *P<uint32_t>(kLen) = 4;
            check("LOCAL_PEERPID succeeds after peer shutdown(SHUT_RDWR)",
                  !call(B_getsockopt, {uint64_t(acc), 0, 2, G(kData), G(kLen)}).err &&
                  *P<int32_t>(kData) == proc::self_pid());
            // Local shutdown(SHUT_WR) also keeps LOCAL_PEERPID working, and peer close still flips to ENOTCONN.
            check("local shutdown(SHUT_WR) succeeds",
                  !call(B_shutdown, {uint64_t(acc), SHUT_WR}).err);
            *P<uint32_t>(kLen) = 4;
            check("LOCAL_PEERPID succeeds after local shutdown(SHUT_WR)",
                  !call(B_getsockopt, {uint64_t(acc), 0, 2, G(kData), G(kLen)}).err);

            // Simulate peer reaped (kNotGuest): accepted guest peer still returns root xucred
            // for LOCAL_PEERCRED and ENOTCONN (not ESRCH!) for LOCAL_PEERPID.
            proc::peer_identity_override = true;
            proc::peer_identity_lookup = proc::PeerLookup::kNotGuest;
            *P<uint32_t>(kLen) = sizeof(Xucred);
            rc = call(B_getsockopt, {uint64_t(acc), 0, 1, G(kData), G(kLen)});
            memcpy(&xu_acc, gmem + kData, sizeof xu_acc);
            check("reaped guest peer retains LOCAL_PEERCRED",
                  !rc.err && *P<uint32_t>(kLen) == 76 && xu_acc.cr_uid == 0);
            *P<uint32_t>(kLen) = 4;
            check("reaped guest peer returns ENOTCONN (not ESRCH) for LOCAL_PEERPID",
                  call(B_getsockopt, {uint64_t(acc), 0, 2, G(kData), G(kLen)}).err == darwin::ENOTCONN_);
            proc::peer_identity_override = false;

            // Now close cli: even though acc called local shutdown(SHUT_WR) and cli called
            // shutdown(SHUT_RDWR), acc must observe ENOTCONN for LOCAL_PEERPID.
            trap::net_fd_closed(cli);
            close(cli);
            cli = -1;
            *P<uint32_t>(kLen) = 4;
            check("LOCAL_PEERPID returns ENOTCONN after local SHUT_WR + peer close",
                  call(B_getsockopt, {uint64_t(acc), 0, 2, G(kData), G(kLen)}).err == darwin::ENOTCONN_);
            trap::net_fd_closed(acc);
            close(acc);
          }
          if (cli >= 0) { trap::net_fd_closed(cli); close(cli); }

          // Shutdown(SHUT_RDWR) BEFORE accept(): must keep peer queryable until client close().
          {
            proc::cred() = root_cred;
            int sc = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            bool sc_ok = sc >= 0 && !call(B_connect, {uint64_t(sc), G(kAddr), slen}).err &&
                         !call(B_shutdown, {uint64_t(sc), SHUT_RDWR}).err;
            proc::cred() = custom.cred;
            auto sa_r = sc_ok ? call(B_accept, {uint64_t(srv), 0, 0}) : trap::Sys::fail(darwin::EINVAL_);
            int sa = sa_r.err ? -1 : static_cast<int>(sa_r.v0);
            check("connect -> shutdown(SHUT_RDWR) -> accept succeeded", sc_ok && sa >= 0);
            if (sa >= 0) {
              *P<uint32_t>(kLen) = 4;
              check("LOCAL_PEERPID succeeds when client called SHUT_RDWR before accept",
                    !call(B_getsockopt, {uint64_t(sa), 0, 2, G(kData), G(kLen)}).err &&
                    *P<int32_t>(kData) == proc::self_pid());
              *P<uint32_t>(kLen) = sizeof(Xucred);
              Xucred xu_sa{};
              auto rc_sa = call(B_getsockopt, {uint64_t(sa), 0, 1, G(kData), G(kLen)});
              memcpy(&xu_sa, gmem + kData, sizeof xu_sa);
              check("LOCAL_PEERCRED retains pre-shutdown root cred",
                    !rc_sa.err && xu_sa.cr_uid == 0);
              trap::net_fd_closed(sc);
              close(sc);
              sc = -1;
              *P<uint32_t>(kLen) = 4;
              check("LOCAL_PEERPID returns ENOTCONN after close following pre-accept SHUT_RDWR",
                    call(B_getsockopt, {uint64_t(sa), 0, 2, G(kData), G(kLen)}).err ==
                    darwin::ENOTCONN_);
              trap::net_fd_closed(sa);
              close(sa);
            }
            if (sc >= 0) { trap::net_fd_closed(sc); close(sc); }
          }

          // Close BEFORE accept() (120 iterations): retains snapshot on accepted socket without
          // leaking/recreating Conn entries for already-closed clients.
          {
            const auto st_pre0 = trap::unix_peer_debug_stats();
            bool preclose_ok = true;
            for (int iter = 0; iter < 120; ++iter) {
              proc::cred() = root_cred;
              int c = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
              if (c < 0 || call(B_connect, {uint64_t(c), G(kAddr), slen}).err) {
                if (c >= 0) { trap::net_fd_closed(c); close(c); }
                preclose_ok = false;
                break;
              }
              trap::net_fd_closed(c);
              close(c);
              proc::cred() = custom.cred;
              auto ar = call(B_accept, {uint64_t(srv), 0, 0});
              if (ar.err) { preclose_ok = false; break; }
              int a = static_cast<int>(ar.v0);
              *P<uint32_t>(kLen) = sizeof(Xucred);
              Xucred xu_pc{};
              auto rc_pc = call(B_getsockopt, {uint64_t(a), 0, 1, G(kData), G(kLen)});
              memcpy(&xu_pc, gmem + kData, sizeof xu_pc);
              *P<uint32_t>(kLen) = 4;
              auto rp_pc = call(B_getsockopt, {uint64_t(a), 0, 2, G(kData), G(kLen)});
              trap::net_fd_closed(a);
              close(a);
              if (rc_pc.err || xu_pc.cr_uid != 0 || rp_pc.err != darwin::ENOTCONN_) {
                preclose_ok = false;
                break;
              }
            }
            const auto st_pre1 = trap::unix_peer_debug_stats();
            check("120 connect-then-close-before-accept cycles retain cred and report ENOTCONN",
                  preclose_ok && st_pre1.conn == st_pre0.conn &&
                  st_pre1.pending == st_pre0.pending && st_pre1.ref_nodes == st_pre0.ref_nodes);
          }

          // Concurrent same-process connections with distinct credentials and independent closes.
          {
            static std::mutex race_mu;
            static std::condition_variable race_cv;
            static bool t1_entered = false, t1_release = false;
            t1_entered = false;
            t1_release = false;
            int cli1 = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            int cli2 = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            check("concurrent same-process client sockets created", cli1 >= 0 && cli2 >= 0);
            if (cli1 >= 0 && cli2 >= 0) {
              hook_connect_fd.store(cli1, std::memory_order_release);
              connect_pre_hook = [](int) {
                std::unique_lock<std::mutex> lk(race_mu);
                t1_entered = true;
                race_cv.notify_all();
                race_cv.wait(lk, [] { return t1_release; });
              };
              connect_post_hook = nullptr;
              int err1 = -1, err2 = -1;
              std::thread t1([&] {
                proc::tl_cred_override = true;
                proc::tl_cred = {};
                proc::tl_cred.ruid = proc::tl_cred.euid = proc::tl_cred.svuid = 1001;
                proc::tl_cred.ngroups = 1;
                proc::tl_cred.groups[0] = 1001;
                err1 = call(B_connect, {uint64_t(cli1), G(kAddr), slen}).err;
                proc::tl_cred_override = false;
              });
              {
                std::unique_lock<std::mutex> lk(race_mu);
                race_cv.wait(lk, [] { return t1_entered; });
              }
              // Non-blocking connect to the same listener returns EAGAIN immediately while t1
              // holds ConnOrderGuard (deterministic proof the gate is held and honors O_NONBLOCK).
              int cli_nb = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
              if (cli_nb >= 0) fcntl(cli_nb, F_SETFL, fcntl(cli_nb, F_GETFL) | O_NONBLOCK);
              const int nb_err =
                  cli_nb >= 0 ? call(B_connect, {uint64_t(cli_nb), G(kAddr), slen}).err : -1;
              check("O_NONBLOCK connect returns EAGAIN while same-listener ConnOrderGuard is held",
                    nb_err == darwin::EAGAIN_);
              if (cli_nb >= 0) { trap::net_fd_closed(cli_nb); close(cli_nb); }
              std::thread t2([&] {
                proc::tl_cred_override = true;
                proc::tl_cred = {};
                proc::tl_cred.ruid = proc::tl_cred.euid = proc::tl_cred.svuid = 1002;
                proc::tl_cred.ngroups = 1;
                proc::tl_cred.groups[0] = 1002;
                err2 = call(B_connect, {uint64_t(cli2), G(kAddr), slen}).err;
                proc::tl_cred_override = false;
              });
              {
                std::lock_guard<std::mutex> lk(race_mu);
                t1_release = true;
                race_cv.notify_all();
              }
              t1.join();
              t2.join();
              hook_connect_fd.store(-1, std::memory_order_release);
              connect_pre_hook = nullptr;
              check("concurrent same-process connect serialized per listener", !err1 && !err2);
              auto a1_r = call(B_accept, {uint64_t(srv), 0, 0});
              auto a2_r = call(B_accept, {uint64_t(srv), 0, 0});
              int a1 = a1_r.err ? -1 : static_cast<int>(a1_r.v0);
              int a2 = a2_r.err ? -1 : static_cast<int>(a2_r.v0);
              if (a1 >= 0 && a2 >= 0) {
                Xucred xu1{}, xu2{};
                *P<uint32_t>(kLen) = sizeof(Xucred);
                auto r1 = call(B_getsockopt, {uint64_t(a1), 0, 1, G(kData), G(kLen)});
                memcpy(&xu1, gmem + kData, sizeof xu1);
                *P<uint32_t>(kLen) = sizeof(Xucred);
                auto r2 = call(B_getsockopt, {uint64_t(a2), 0, 1, G(kData), G(kLen)});
                memcpy(&xu2, gmem + kData, sizeof xu2);
                check("concurrent same-process accepts preserve exact FIFO client creds",
                      !r1.err && !r2.err && xu1.cr_uid == 1001 && xu2.cr_uid == 1002);
                // Close cli1 ONLY: a1 must flip to ENOTCONN while a2 stays live with uid 1002.
                trap::net_fd_closed(cli1);
                close(cli1);
                cli1 = -1;
                *P<uint32_t>(kLen) = 4;
                auto p1 = call(B_getsockopt, {uint64_t(a1), 0, 2, G(kData), G(kLen)});
                *P<uint32_t>(kLen) = 4;
                auto p2 = call(B_getsockopt, {uint64_t(a2), 0, 2, G(kData), G(kLen)});
                check("closing cli1 invalidates only a1 and leaves a2 live",
                      p1.err == darwin::ENOTCONN_ && !p2.err && *P<int32_t>(kData) == proc::self_pid());
              } else {
                check("concurrent same-process accepts succeeded", false);
              }
              if (a1 >= 0) { trap::net_fd_closed(a1); close(a1); }
              if (a2 >= 0) { trap::net_fd_closed(a2); close(a2); }
            }
            if (cli1 >= 0) { trap::net_fd_closed(cli1); close(cli1); }
            // Stream connect where server unlinks path right after connect() (!after_ok):
          // PendingConn must be rolled back (never left stuck on listener.pending).
          {
            const auto st_su0 = trap::unix_peer_debug_stats();
            static char spath_unlink[128];
            snprintf(spath_unlink, sizeof spath_unlink, "%s/su.sock", lp_dir);
            unlink(spath_unlink);
            int srv_u = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            uint32_t sulen = write_darwin_un(kPeer, spath_unlink);
            bool su_ok = srv_u >= 0 && !call(B_bind, {uint64_t(srv_u), G(kPeer), sulen}).err &&
                         !call(B_listen, {uint64_t(srv_u), 4}).err;
            int cli_u = su_ok ? static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0) : -1;
            if (su_ok && cli_u >= 0) {
              hook_connect_fd.store(cli_u, std::memory_order_release);
              connect_pre_hook = nullptr;
              connect_post_hook = [](int) { unlink(spath_unlink); };
              auto r_u = call(B_connect, {uint64_t(cli_u), G(kPeer), sulen});
              hook_connect_fd.store(-1, std::memory_order_release);
              connect_post_hook = nullptr;
              const auto st_su1 = trap::unix_peer_debug_stats();
              check("stream connect rolls back PendingConn when path unlinked before finish",
                    !r_u.err && st_su1.pending == st_su0.pending);
              auto acc_ur = call(B_accept, {uint64_t(srv_u), 0, 0});
              int acc_u = acc_ur.err ? -1 : static_cast<int>(acc_ur.v0);
              if (acc_u >= 0) { trap::net_fd_closed(acc_u); close(acc_u); }
            }
            if (cli_u >= 0) { trap::net_fd_closed(cli_u); close(cli_u); }
            if (srv_u >= 0) { trap::net_fd_closed(srv_u); close(srv_u); }
            unlink(spath_unlink);
          }

          // PendingConn SCM_RIGHTS: (1) close listener before accept drains queued ref;
          // (2) close client before accept splices queued ref onto acc for delivery.
          for (int mode = 0; mode < 2; ++mode) {
            const auto st_pr0 = trap::unix_peer_debug_stats();
            char pr_path[128];
            snprintf(pr_path, sizeof pr_path, "%s/pr.sock", lp_dir);
            unlink(pr_path);
            int srv_p = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            uint32_t prlen = write_darwin_un(kPeer, pr_path);
            bool pr_ok = srv_p >= 0 && !call(B_bind, {uint64_t(srv_p), G(kPeer), prlen}).err &&
                         !call(B_listen, {uint64_t(srv_p), 4}).err;
            int cli_p = pr_ok ? static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0) : -1;
            int payload_sp[2] = {-1, -1};
            if (pr_ok && cli_p >= 0 && !call(B_connect, {uint64_t(cli_p), G(kPeer), prlen}).err &&
                make_pair(payload_sp)) {
              check("pre-accept SCM_RIGHTS sendmsg succeeded",
                    !send_rights(cli_p, payload_sp[1]).err);
              trap::net_fd_closed(payload_sp[1]);
              close(payload_sp[1]);
              if (mode == 0) {
                trap::net_fd_closed(cli_p);
                close(cli_p);
                trap::net_fd_closed(srv_p);
                close(srv_p);
              } else {
                trap::net_fd_closed(cli_p);
                close(cli_p);
                auto acc_pr = call(B_accept, {uint64_t(srv_p), 0, 0});
                int acc_p = acc_pr.err ? -1 : static_cast<int>(acc_pr.v0);
                int rfd = -1;
                check("pre-accept SCM_RIGHTS spliced onto accepted socket and received",
                      acc_p >= 0 && !recv_rights(acc_p, 32, 0, &rfd, nullptr).err && rfd >= 0);
                if (rfd >= 0) { trap::net_fd_closed(rfd); close(rfd); }
                if (acc_p >= 0) { trap::net_fd_closed(acc_p); close(acc_p); }
                trap::net_fd_closed(srv_p);
                close(srv_p);
              }
              trap::net_fd_closed(payload_sp[0]);
              close(payload_sp[0]);
            } else {
              if (cli_p >= 0) { trap::net_fd_closed(cli_p); close(cli_p); }
              if (srv_p >= 0) { trap::net_fd_closed(srv_p); close(srv_p); }
            }
            unlink(pr_path);
            const auto st_pr1 = trap::unix_peer_debug_stats();
            check(mode == 0
                      ? "pre-accept SCM_RIGHTS drained on listener close"
                      : "pre-accept SCM_RIGHTS spliced on accept leaks zero refs",
                  st_pr1.in_flight_rights == st_pr0.in_flight_rights &&
                  st_pr1.pending == st_pr0.pending && st_pr1.conn == st_pr0.conn &&
                  st_pr1.ref_nodes == st_pr0.ref_nodes);
          }

          if (cli2 >= 0) { trap::net_fd_closed(cli2); close(cli2); }

            // Stress 16 rounds of concurrent same-process pairs with distinct credentials.
            bool stress_ok = true;
            for (int iter = 0; iter < 16 && stress_ok; ++iter) {
              int c1 = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
              int c2 = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
              int e1 = -1, e2 = -1;
              const uint32_t u1 = static_cast<uint32_t>(2000 + iter);
              const uint32_t u2 = static_cast<uint32_t>(3000 + iter);
              std::thread s1([&] {
                proc::tl_cred_override = true;
                proc::tl_cred = {};
                proc::tl_cred.ruid = proc::tl_cred.euid = proc::tl_cred.svuid = u1;
                e1 = call(B_connect, {uint64_t(c1), G(kAddr), slen}).err;
                proc::tl_cred_override = false;
              });
              std::thread s2([&] {
                proc::tl_cred_override = true;
                proc::tl_cred = {};
                proc::tl_cred.ruid = proc::tl_cred.euid = proc::tl_cred.svuid = u2;
                e2 = call(B_connect, {uint64_t(c2), G(kAddr), slen}).err;
                proc::tl_cred_override = false;
              });
              s1.join();
              s2.join();
              auto ar1 = call(B_accept, {uint64_t(srv), 0, 0});
              auto ar2 = call(B_accept, {uint64_t(srv), 0, 0});
              int aa1 = ar1.err ? -1 : static_cast<int>(ar1.v0);
              int aa2 = ar2.err ? -1 : static_cast<int>(ar2.v0);
              if (e1 || e2 || aa1 < 0 || aa2 < 0) {
                stress_ok = false;
              } else {
                Xucred x1{}, x2{};
                *P<uint32_t>(kLen) = sizeof(Xucred);
                auto gx1 = call(B_getsockopt, {uint64_t(aa1), 0, 1, G(kData), G(kLen)});
                memcpy(&x1, gmem + kData, sizeof x1);
                *P<uint32_t>(kLen) = sizeof(Xucred);
                auto gx2 = call(B_getsockopt, {uint64_t(aa2), 0, 1, G(kData), G(kLen)});
                memcpy(&x2, gmem + kData, sizeof x2);
                const bool ordered = (!gx1.err && !gx2.err &&
                                      ((x1.cr_uid == u1 && x2.cr_uid == u2) ||
                                       (x1.cr_uid == u2 && x2.cr_uid == u1)));
                int first_cli = (x1.cr_uid == u1) ? c1 : c2;
                int second_cli = (x1.cr_uid == u1) ? c2 : c1;
                trap::net_fd_closed(first_cli);
                close(first_cli);
                *P<uint32_t>(kLen) = 4;
                auto qp1 = call(B_getsockopt, {uint64_t(aa1), 0, 2, G(kData), G(kLen)});
                *P<uint32_t>(kLen) = 4;
                auto qp2 = call(B_getsockopt, {uint64_t(aa2), 0, 2, G(kData), G(kLen)});
                if (!ordered || qp1.err != darwin::ENOTCONN_ || qp2.err != 0) stress_ok = false;
                trap::net_fd_closed(second_cli);
                close(second_cli);
                c1 = c2 = -1;
              }
              if (c1 >= 0) { trap::net_fd_closed(c1); close(c1); }
              if (c2 >= 0) { trap::net_fd_closed(c2); close(c2); }
              if (aa1 >= 0) { trap::net_fd_closed(aa1); close(aa1); }
              if (aa2 >= 0) { trap::net_fd_closed(aa2); close(aa2); }
            }
            check("16 concurrent same-process connect pairs never swap identities", stress_ok);
          }

          // Concurrent accepts paused after host accept4() must preserve exact FIFO dequeue
          // order through unix_peer_note_accept() without swapping client credentials.
          {
            static std::mutex acc_mu;
            static std::condition_variable acc_cv;
            static bool a1_entered = false, a1_release = false;
            static std::atomic<int> acc_calls{0};
            a1_entered = false;
            a1_release = false;
            acc_calls.store(0, std::memory_order_release);
            int c1 = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            int c2 = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            proc::Cred cred1{}, cred2{};
            cred1.ruid = cred1.euid = cred1.svuid = 4001;
            cred2.ruid = cred2.euid = cred2.svuid = 4002;
            proc::cred() = cred1;
            const bool c1_ok = c1 >= 0 && !call(B_connect, {uint64_t(c1), G(kAddr), slen}).err;
            proc::cred() = cred2;
            const bool c2_ok = c2 >= 0 && !call(B_connect, {uint64_t(c2), G(kAddr), slen}).err;
            proc::cred() = custom.cred;
            if (c1_ok && c2_ok) {
              hook_accept4_fd.store(srv, std::memory_order_release);
              accept4_post_hook = [](int, int) {
                if (acc_calls.fetch_add(1, std::memory_order_acq_rel) == 0) {
                  std::unique_lock<std::mutex> lk(acc_mu);
                  a1_entered = true;
                  acc_cv.notify_all();
                  acc_cv.wait(lk, [] { return a1_release; });
                }
              };
              int a1 = -1, a2 = -1;
              int ae1 = -1, ae2 = -1;
              std::atomic<bool> a2_done{false};
              std::thread at1([&] {
                auto r = call(B_accept, {uint64_t(srv), 0, 0});
                ae1 = r.err;
                a1 = r.err ? -1 : static_cast<int>(r.v0);
              });
              {
                std::unique_lock<std::mutex> lk(acc_mu);
                acc_cv.wait(lk, [] { return a1_entered; });
              }
              std::thread at2([&] {
                auto r = call(B_accept, {uint64_t(srv), 0, 0});
                ae2 = r.err;
                a2 = r.err ? -1 : static_cast<int>(r.v0);
                a2_done.store(true, std::memory_order_release);
              });
              std::this_thread::sleep_for(std::chrono::milliseconds(40));
              const bool serialized = !a2_done.load(std::memory_order_acquire);
              {
                std::lock_guard<std::mutex> lk(acc_mu);
                a1_release = true;
                acc_cv.notify_all();
              }
              at1.join();
              at2.join();
              hook_accept4_fd.store(-1, std::memory_order_release);
              accept4_post_hook = nullptr;
              Xucred x1{}, x2{};
              int g1 = -1, g2 = -1;
              if (a1 >= 0 && a2 >= 0) {
                *P<uint32_t>(kLen) = sizeof(Xucred);
                g1 = call(B_getsockopt, {uint64_t(a1), 0, 1, G(kData), G(kLen)}).err;
                memcpy(&x1, gmem + kData, sizeof x1);
                *P<uint32_t>(kLen) = sizeof(Xucred);
                g2 = call(B_getsockopt, {uint64_t(a2), 0, 1, G(kData), G(kLen)}).err;
                memcpy(&x2, gmem + kData, sizeof x2);
                trap::net_fd_closed(c1);
                close(c1);
                c1 = -1;
                *P<uint32_t>(kLen) = 4;
                auto p1 = call(B_getsockopt, {uint64_t(a1), 0, 2, G(kData), G(kLen)});
                *P<uint32_t>(kLen) = 4;
                auto p2 = call(B_getsockopt, {uint64_t(a2), 0, 2, G(kData), G(kLen)});
                check("concurrent accepts paused after accept4 stay serialized and keep FIFO creds",
                      serialized && !ae1 && !ae2 && !g1 && !g2 &&
                      x1.cr_uid == 4001 && x2.cr_uid == 4002 &&
                      p1.err == darwin::ENOTCONN_ && !p2.err);
              } else {
                check("concurrent accepts paused after accept4 succeeded", false);
              }
              if (a1 >= 0) { trap::net_fd_closed(a1); close(a1); }
              if (a2 >= 0) { trap::net_fd_closed(a2); close(a2); }
            }
            if (c1 >= 0) { trap::net_fd_closed(c1); close(c1); }
            if (c2 >= 0) { trap::net_fd_closed(c2); close(c2); }
          }

          // Single-connection concurrent accept() must never block inside accept4() while
          // holding bound_accept_locks: verify fd has O_NONBLOCK set during accept4(),
          // listener blocking mode is restored afterward, and a nonblocking probe returns
          // EAGAIN immediately while the losing acceptor waits outside locks for c2.
          {
            static std::atomic<bool> saw_nb_in_accept4{false};
            bool all_ok = true;
            for (int round = 0; round < 20 && all_ok; ++round) {
              saw_nb_in_accept4.store(false, std::memory_order_release);
              hook_accept4_fd.store(srv, std::memory_order_release);
              accept4_post_hook = [](int lfd, int) {
                saw_nb_in_accept4.store((fcntl(lfd, F_GETFL) & O_NONBLOCK) != 0,
                                        std::memory_order_release);
              };
              int c1 = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
              if (c1 < 0 || call(B_connect, {uint64_t(c1), G(kAddr), slen}).err) {
                if (c1 >= 0) { trap::net_fd_closed(c1); close(c1); }
                all_ok = false;
                break;
              }
              std::atomic<int> one_done{0};
              int a1 = -1, a2 = -1, ae1 = -1, ae2 = -1;
              std::thread at1([&] {
                auto r = call(B_accept, {uint64_t(srv), 0, 0});
                ae1 = r.err;
                a1 = r.err ? -1 : static_cast<int>(r.v0);
                one_done.fetch_add(1, std::memory_order_acq_rel);
              });
              std::thread at2([&] {
                auto r = call(B_accept, {uint64_t(srv), 0, 0});
                ae2 = r.err;
                a2 = r.err ? -1 : static_cast<int>(r.v0);
                one_done.fetch_add(1, std::memory_order_acq_rel);
              });
              while (one_done.load(std::memory_order_acquire) == 0) std::this_thread::yield();
              // Probe nonblocking: deadlocks immediately if the losing acceptor held
              // bound_accept_locks across a blocking accept4().
              int probe_err = -1;
              {
                shm::Hold sh(*trap::g_status_lock);
                int fl = fcntl(srv, F_GETFL);
                if (fl >= 0) (void)fcntl(srv, F_SETFL, fl | O_NONBLOCK);
              }
              probe_err = call(B_accept, {uint64_t(srv), 0, 0}).err;
              {
                shm::Hold sh(*trap::g_status_lock);
                int fl = fcntl(srv, F_GETFL);
                if (fl >= 0) (void)fcntl(srv, F_SETFL, fl & ~O_NONBLOCK);
              }
              const bool srv_restored_blocking = (fcntl(srv, F_GETFL) & O_NONBLOCK) == 0;
              int c2 = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
              const bool c2_ok = c2 >= 0 && !call(B_connect, {uint64_t(c2), G(kAddr), slen}).err;
              at1.join();
              at2.join();
              hook_accept4_fd.store(-1, std::memory_order_release);
              accept4_post_hook = nullptr;
              int a_extra = -1;
              if (c2_ok && (a1 < 0 || a2 < 0)) {
                auto rx = call(B_accept, {uint64_t(srv), 0, 0});
                if (!rx.err) a_extra = static_cast<int>(rx.v0);
              }
              const bool accepted_nb_clear =
                  (a1 < 0 || (fcntl(a1, F_GETFL) & O_NONBLOCK) == 0) &&
                  (a2 < 0 || (fcntl(a2, F_GETFL) & O_NONBLOCK) == 0);
              if (!saw_nb_in_accept4.load(std::memory_order_acquire) ||
                  probe_err != darwin::EAGAIN_ || !srv_restored_blocking || !c2_ok ||
                  !accepted_nb_clear || (a1 < 0 && ae1 != darwin::EAGAIN_) ||
                  (a2 < 0 && ae2 != darwin::EAGAIN_)) {
                all_ok = false;
              }
              if (a_extra >= 0) { trap::net_fd_closed(a_extra); close(a_extra); }
              if (a1 >= 0) { trap::net_fd_closed(a1); close(a1); }
              if (a2 >= 0) { trap::net_fd_closed(a2); close(a2); }
              trap::net_fd_closed(c1);
              close(c1);
              if (c2 >= 0) { trap::net_fd_closed(c2); close(c2); }
            }
            hook_accept4_fd.store(-1, std::memory_order_release);
            accept4_post_hook = nullptr;
            check("20 single-connection concurrent accepts never block holding accept_lock", all_ok);
          }

          // Closing a blocking listener right after accept4() returns must still clear
          // SOCK_NONBLOCK on the accepted socket (fall back to last_was_nonblock).
          {
            char spath_nb[128];
            snprintf(spath_nb, sizeof spath_nb, "%s/snb.sock", lp_dir);
            unlink(spath_nb);
            int srv_nb = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            uint32_t nb_len = write_darwin_un(kPeer, spath_nb);
            bool nb_ok = srv_nb >= 0 && !call(B_bind, {uint64_t(srv_nb), G(kPeer), nb_len}).err &&
                         !call(B_listen, {uint64_t(srv_nb), 2}).err;
            int cli_nb = nb_ok ? static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0) : -1;
            if (nb_ok && cli_nb >= 0 && !call(B_connect, {uint64_t(cli_nb), G(kPeer), nb_len}).err) {
              hook_accept4_fd.store(srv_nb, std::memory_order_release);
              accept4_post_hook = [](int lfd, int) { close(lfd); };
              auto ar = call(B_accept, {uint64_t(srv_nb), 0, 0});
              hook_accept4_fd.store(-1, std::memory_order_release);
              accept4_post_hook = nullptr;
              int a_nb = ar.err ? -1 : static_cast<int>(ar.v0);
              check("accept clears SOCK_NONBLOCK when blocking listener closes concurrently",
                    a_nb >= 0 && (fcntl(a_nb, F_GETFL) & O_NONBLOCK) == 0);
              if (a_nb >= 0) { trap::net_fd_closed(a_nb); close(a_nb); }
              trap::net_fd_closed(srv_nb);  // fd already closed by hook
              srv_nb = -1;
            }
            if (cli_nb >= 0) { trap::net_fd_closed(cli_nb); close(cli_nb); }
            if (srv_nb >= 0) { trap::net_fd_closed(srv_nb); close(srv_nb); }
            unlink(spath_nb);
          }

          // accept() on a bound AF_UNIX SOCK_DGRAM or non-listening SOCK_STREAM must fail
          // immediately without entering the accept_lidx poll() loop.
          {
            char dpath_acc[128], spath_nl[128];
            snprintf(dpath_acc, sizeof dpath_acc, "%s/dacc.sock", lp_dir);
            snprintf(spath_nl, sizeof spath_nl, "%s/snl.sock", lp_dir);
            unlink(dpath_acc);
            unlink(spath_nl);
            int dg_b = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
            int st_b = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            uint32_t da_len = write_darwin_un(kPeer, dpath_acc);
            uint32_t nl_len = write_darwin_un(kData, spath_nl);
            bool b_ok = dg_b >= 0 && st_b >= 0 &&
                        !call(B_bind, {uint64_t(dg_b), G(kPeer), da_len}).err &&
                        !call(B_bind, {uint64_t(st_b), G(kData), nl_len}).err;
            check("accept on bound non-listening Unix sockets returns immediately",
                  b_ok &&
                  call(B_accept, {uint64_t(dg_b), 0, 0}).err == darwin::err(EOPNOTSUPP) &&
                  call(B_accept, {uint64_t(st_b), 0, 0}).err == darwin::EINVAL_);
            if (dg_b >= 0) { trap::net_fd_closed(dg_b); close(dg_b); }
            if (st_b >= 0) { trap::net_fd_closed(st_b); close(st_b); }
            unlink(dpath_acc);
            unlink(spath_nl);
          }

          // dup() alias created BEFORE bind()/connect() must inherit g_unix_carrier_bits so
          // a blocking read on the alias still releases newly arriving SCM_RIGHTS refs.
          {
            const auto st0 = trap::unix_peer_debug_stats();
            int s_orig = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            int s_alias = s_orig >= 0 ? dup(s_orig) : -1;
            if (s_alias >= 0) trap::necp_duplicated(s_orig, s_alias);
            const bool pre_connect_bit = s_alias >= 0 && trap::unix_fd_can_receive_rights(s_alias);
            int acc_al = -1;
            int payload_al[2] = {-1, -1};
            if (pre_connect_bit && !call(B_connect, {uint64_t(s_orig), G(kAddr), slen}).err &&
                make_pair(payload_al)) {
              auto ar = call(B_accept, {uint64_t(srv), 0, 0});
              acc_al = ar.err ? -1 : static_cast<int>(ar.v0);
              std::atomic<bool> rx_go{false};
              ssize_t rx_n = -1;
              std::thread rx_t([&] {
                rx_go.store(true, std::memory_order_release);
                char b = 0;
                iovec iov{&b, 1};
                rx_n = trap::unix_read_discard_rights(s_alias, &iov, 1);
              });
              while (!rx_go.load(std::memory_order_acquire)) std::this_thread::yield();
              std::this_thread::sleep_for(std::chrono::milliseconds(30));
              const bool sent = acc_al >= 0 && !send_rights(acc_al, payload_al[1]).err;
              trap::net_fd_closed(payload_al[1]);
              close(payload_al[1]);
              rx_t.join();
              *P<uint32_t>(kLen) = 4;
              const bool closed =
                  call(B_getsockopt, {uint64_t(payload_al[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_;
              trap::net_fd_closed(payload_al[0]);
              close(payload_al[0]);
              if (acc_al >= 0) { trap::net_fd_closed(acc_al); close(acc_al); }
              trap::net_fd_closed(s_alias);
              close(s_alias);
              trap::net_fd_closed(s_orig);
              close(s_orig);
              const auto st1 = trap::unix_peer_debug_stats();
              check("pre-connect dup alias inherits carrier bit and releases arriving SCM_RIGHTS",
                    sent && rx_n == 1 && closed &&
                    st1.in_flight_rights == st0.in_flight_rights &&
                    st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes);
            } else {
              if (s_alias >= 0) { trap::net_fd_closed(s_alias); close(s_alias); }
              if (s_orig >= 0) { trap::net_fd_closed(s_orig); close(s_orig); }
              check("pre-connect dup alias carrier bit setup", false);
            }
          }
          {
            const auto st0 = trap::unix_peer_debug_stats();
            char dpath_da[128];
            snprintf(dpath_da, sizeof dpath_da, "%s/dda.sock", lp_dir);
            unlink(dpath_da);
            uint32_t da_len = write_darwin_un(kPeer, dpath_da);
            int d_orig = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
            int d_alias = d_orig >= 0 ? dup(d_orig) : -1;
            if (d_alias >= 0) trap::necp_duplicated(d_orig, d_alias);
            int d_tx = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
            int payload_da[2] = {-1, -1};
            const bool pre_bind_bit = d_alias >= 0 && trap::unix_fd_can_receive_rights(d_alias);
            if (pre_bind_bit && d_tx >= 0 &&
                !call(B_bind, {uint64_t(d_orig), G(kPeer), da_len}).err && make_pair(payload_da)) {
              std::atomic<bool> rx_go{false};
              ssize_t rx_n = -1;
              std::thread rx_t([&] {
                rx_go.store(true, std::memory_order_release);
                char b = 0;
                iovec iov{&b, 1};
                rx_n = trap::unix_read_discard_rights(d_alias, &iov, 1);
              });
              while (!rx_go.load(std::memory_order_acquire)) std::this_thread::yield();
              std::this_thread::sleep_for(std::chrono::milliseconds(30));
              gmem[kData] = 'A';
              uint32_t clen = 12 + 4;
              uint32_t hdr[3] = {clen, 0xffff, 1};
              memcpy(gmem + kData + 16, hdr, sizeof hdr);
              memcpy(gmem + kData + 28, &payload_da[1], 4);
              *P<iovec>(kAddr) = {gmem + kData, 1};
              *P<MsgHeader>(kLen) = {G(kPeer), da_len, 0, P<iovec>(kAddr), 1, 0,
                                     G(kData + 16), clen, 0};
              const bool sent = !call(B_sendmsg, {uint64_t(d_tx), G(kLen), 0}).err;
              trap::net_fd_closed(payload_da[1]);
              close(payload_da[1]);
              rx_t.join();
              *P<uint32_t>(kLen) = 4;
              const bool closed =
                  call(B_getsockopt, {uint64_t(payload_da[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_;
              trap::net_fd_closed(payload_da[0]);
              close(payload_da[0]);
              trap::net_fd_closed(d_tx);
              close(d_tx);
              trap::net_fd_closed(d_alias);
              close(d_alias);
              trap::net_fd_closed(d_orig);
              close(d_orig);
              unlink(dpath_da);
              const auto st1 = trap::unix_peer_debug_stats();
              check("pre-bind dgram dup alias inherits carrier bit and releases arriving SCM_RIGHTS",
                    sent && rx_n == 1 && closed &&
                    st1.in_flight_rights == st0.in_flight_rights &&
                    st1.bound == st0.bound && st1.conn == st0.conn &&
                    st1.ref_nodes == st0.ref_nodes);
            } else {
              if (d_tx >= 0) { trap::net_fd_closed(d_tx); close(d_tx); }
              if (d_alias >= 0) { trap::net_fd_closed(d_alias); close(d_alias); }
              if (d_orig >= 0) { trap::net_fd_closed(d_orig); close(d_orig); }
              unlink(dpath_da);
              check("pre-bind dgram dup alias carrier bit setup", false);
            }
          }

          // 0-byte read on an AF_UNIX SOCK_DGRAM carrier still dequeues a datagram on Linux:
          // unix_read_discard_rights with iov_len==0 must release its InFlightRef.
          {
            const auto st0 = trap::unix_peer_debug_stats();
            int dcar[2] = {-1, -1}, sp_z0[2] = {-1, -1};
            auto dr = call(B_socketpair, {1, SOCK_DGRAM, 0, G(kData)});
            if (!dr.err) memcpy(dcar, gmem + kData, sizeof dcar);
            if (!dr.err && make_pair(sp_z0)) {
              const bool sent = !send_rights(dcar[0], sp_z0[1]).err;
              trap::net_fd_closed(sp_z0[1]);
              close(sp_z0[1]);
              iovec zero_iov{nullptr, 0};
              const ssize_t nr = trap::unix_read_discard_rights(dcar[1], &zero_iov, 1);
              *P<uint32_t>(kLen) = 4;
              const bool closed =
                  call(B_getsockopt, {uint64_t(sp_z0[0]), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_;
              trap::net_fd_closed(sp_z0[0]);
              close(sp_z0[0]);
              trap::net_fd_closed(dcar[0]);
              close(dcar[0]);
              trap::net_fd_closed(dcar[1]);
              close(dcar[1]);
              const auto st1 = trap::unix_peer_debug_stats();
              check("0-byte dgram read-discard releases queued SCM_RIGHTS ref",
                    sent && nr == 0 && closed &&
                    st1.in_flight_rights == st0.in_flight_rights &&
                    st1.conn == st0.conn && st1.ref_nodes == st0.ref_nodes);
            } else {
              if (dcar[0] >= 0) { trap::net_fd_closed(dcar[0]); close(dcar[0]); }
              if (dcar[1] >= 0) { trap::net_fd_closed(dcar[1]); close(dcar[1]); }
              check("0-byte dgram read-discard test setup", false);
            }
          }

          // Closing listener and unlinking pathname after accept() but before client finishes
          // unix_peer_finish_stream_connect() must preserve saved creds and endpoint links.
          {
            static std::mutex cl_mu;
            static std::condition_variable cl_cv;
            static bool cl_entered = false, cl_release = false;
            cl_entered = false;
            cl_release = false;
            char spath_cl[128];
            snprintf(spath_cl, sizeof spath_cl, "%s/scl.sock", lp_dir);
            unlink(spath_cl);
            proc::cred() = root_cred;
            int srv_cl = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
            uint32_t cl_len = write_darwin_un(kPeer, spath_cl);
            bool cl_ok = srv_cl >= 0 && !call(B_bind, {uint64_t(srv_cl), G(kPeer), cl_len}).err &&
                         !call(B_listen, {uint64_t(srv_cl), 4}).err;
            int cli_cl = cl_ok ? static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0) : -1;
            if (cl_ok && cli_cl >= 0) {
              hook_connect_fd.store(cli_cl, std::memory_order_release);
              connect_pre_hook = nullptr;
              connect_post_hook = [](int) {
                std::unique_lock<std::mutex> lk(cl_mu);
                cl_entered = true;
                cl_cv.notify_all();
                cl_cv.wait(lk, [] { return cl_release; });
              };
              int ct_err = -1;
              std::thread ct([&] {
                proc::tl_cred_override = true;
                proc::tl_cred = custom.cred;
                ct_err = call(B_connect, {uint64_t(cli_cl), G(kPeer), cl_len}).err;
                proc::tl_cred_override = false;
              });
              {
                std::unique_lock<std::mutex> lk(cl_mu);
                cl_cv.wait(lk, [] { return cl_entered; });
              }
              auto acc_clr = call(B_accept, {uint64_t(srv_cl), 0, 0});
              int acc_cl = acc_clr.err ? -1 : static_cast<int>(acc_clr.v0);
              trap::net_fd_closed(srv_cl);
              close(srv_cl);
              srv_cl = -1;
              unlink(spath_cl);
              {
                std::lock_guard<std::mutex> lk(cl_mu);
                cl_release = true;
                cl_cv.notify_all();
              }
              ct.join();
              hook_connect_fd.store(-1, std::memory_order_release);
              connect_post_hook = nullptr;
              proc::Cred after_cred{};
              after_cred.ruid = after_cred.euid = after_cred.svuid = 9999;
              proc::cred() = after_cred;
              Xucred xu_acc{}, xu_cli{};
              int rc_acc = -1, rc_cli = -1, rp_acc = -1, rp_cli = -1;
              if (acc_cl >= 0) {
                *P<uint32_t>(kLen) = sizeof(Xucred);
                rc_acc = call(B_getsockopt, {uint64_t(acc_cl), 0, 1, G(kData), G(kLen)}).err;
                memcpy(&xu_acc, gmem + kData, sizeof xu_acc);
                *P<uint32_t>(kLen) = 4;
                rp_acc = call(B_getsockopt, {uint64_t(acc_cl), 0, 2, G(kData), G(kLen)}).err;
                *P<uint32_t>(kLen) = sizeof(Xucred);
                rc_cli = call(B_getsockopt, {uint64_t(cli_cl), 0, 1, G(kData), G(kLen)}).err;
                memcpy(&xu_cli, gmem + kData, sizeof xu_cli);
                *P<uint32_t>(kLen) = 4;
                rp_cli = call(B_getsockopt, {uint64_t(cli_cl), 0, 2, G(kData), G(kLen)}).err;
                proc::peer_identity_override = true;
                proc::peer_identity_lookup = proc::PeerLookup::kNotGuest;
                *P<uint32_t>(kLen) = 4;
                const int reaped_err =
                    call(B_getsockopt, {uint64_t(acc_cl), 0, 2, G(kData), G(kLen)}).err;
                proc::peer_identity_override = false;
                check("listener close+unlink after accept preserves credentials and guest links",
                      !ct_err && !rc_acc && xu_acc.cr_uid == 501 && !rp_acc &&
                      !rc_cli && xu_cli.cr_uid == 0 && !rp_cli &&
                      reaped_err == darwin::ENOTCONN_);
                trap::net_fd_closed(acc_cl);
                close(acc_cl);
              } else {
                check("accept before listener close+unlink succeeded", false);
              }
            }
            if (cli_cl >= 0) { trap::net_fd_closed(cli_cl); close(cli_cl); }
            if (srv_cl >= 0) { trap::net_fd_closed(srv_cl); close(srv_cl); }
            unlink(spath_cl);
            proc::cred() = custom.cred;
          }

          // Listen-time server credential snapshot (XNU unp_listen): bind as root, drop to 501
          // before listen(), verify client LOCAL_PEERCRED observes 501.
          proc::cred() = root_cred;
          int srv2 = static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0);
          uint32_t slen2 = write_darwin_un(kPeer, spath2);
          bool srv2_bound = srv2 >= 0 && !call(B_bind, {uint64_t(srv2), G(kPeer), slen2}).err;
          proc::cred() = custom.cred;  // drop privileges between bind() and listen()
          bool srv2_ok = srv2_bound && !call(B_listen, {uint64_t(srv2), 4}).err;
          int cli2 = srv2_ok ? static_cast<int>(call(B_socket, {1, SOCK_STREAM, 0}).v0) : -1;
          if (cli2 >= 0 && !call(B_connect, {uint64_t(cli2), G(kPeer), slen2}).err) {
            *P<uint32_t>(kLen) = sizeof(Xucred);
            auto rc2 = call(B_getsockopt, {uint64_t(cli2), 0, 1, G(kData), G(kLen)});
            Xucred xu2{};
            memcpy(&xu2, gmem + kData, sizeof xu2);
            check("client LOCAL_PEERCRED captures listen-time server cred (after bind privdrop)",
                  !rc2.err && *P<uint32_t>(kLen) == 76 && xu2.cr_uid == 501 &&
                  xu2.cr_ngroups == 3 && xu2.cr_groups[0] == 80);
          } else {
            check("listen-time cred test connection established", false);
          }
          if (cli2 >= 0) { trap::net_fd_closed(cli2); close(cli2); }
          if (srv2 >= 0) { trap::net_fd_closed(srv2); close(srv2); }

          // External live host peer (Android panel connecting to guest/panel/mac-input.c):
          // forked host child is NOT in guest process table -> LOCAL_PEERPID must return ESRCH!
          int ext_pipe[2] = {-1, -1};
          if (pipe(ext_pipe) == 0) {
            pid_t ext_pid = fork();
            if (ext_pid == 0) {
              close(ext_pipe[1]);
              close(srv);
              int ec = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
              sockaddr_un eun{};
              eun.sun_family = AF_UNIX;
              snprintf(eun.sun_path, sizeof eun.sun_path, "%s", spath);
              if (ec >= 0 && connect(ec, reinterpret_cast<sockaddr*>(&eun), sizeof eun) == 0) {
                char b = 0;
                (void)read(ext_pipe[0], &b, 1);
              }
              if (ec >= 0) close(ec);
              _exit(0);
            }
            close(ext_pipe[0]);
            if (ext_pid > 0) {
              bool ext_arrived = readable(srv, 3000);
              auto ext_acc_r = ext_arrived ? call(B_accept, {uint64_t(srv), 0, 0})
                                           : trap::Sys::fail(darwin::ETIMEDOUT_);
              int ext_acc = ext_acc_r.err ? -1 : static_cast<int>(ext_acc_r.v0);
              check("accepted external host peer connection", ext_acc >= 0);
              if (ext_acc >= 0) {
                *P<uint32_t>(kLen) = 4;
                check("live external host peer LOCAL_PEERPID returns ESRCH (mac-input contract)",
                      call(B_getsockopt, {uint64_t(ext_acc), 0, 2, G(kData), G(kLen)}).err == darwin::ESRCH_);
                trap::net_fd_closed(ext_acc);
                close(ext_acc);
              }
              (void)write(ext_pipe[1], "x", 1);
              int st = 0;
              while (waitpid(ext_pid, &st, 0) < 0 && errno == EINTR) {}
            }
            close(ext_pipe[1]);
          }
          trap::net_fd_closed(srv);
          close(srv);
        }

        // Connected pathname AF_UNIX SOCK_DGRAM (bind + connect + len<2/AF_INET + reconnect +
        // disconnect + server close + unlink/rebind at same path).
        proc::cred() = custom.cred;
        int ds1 = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
        int ds2 = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
        int dc = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
        uint32_t dlen1 = write_darwin_un(kAddr, dpath1);
        uint32_t dlen2 = write_darwin_un(kPeer, dpath2);
        bool d_ok = ds1 >= 0 && ds2 >= 0 && dc >= 0 &&
                    !call(B_bind, {uint64_t(ds1), G(kAddr), dlen1}).err &&
                    !call(B_bind, {uint64_t(ds2), G(kPeer), dlen2}).err &&
                    !call(B_connect, {uint64_t(dc), G(kAddr), dlen1}).err;
        check("pathname AF_UNIX SOCK_DGRAM bound and connected", d_ok);
        if (d_ok) {
          *P<uint32_t>(kLen) = sizeof(Xucred);
          check("pathname dgram LOCAL_PEERCRED returns EINVAL",
                call(B_getsockopt, {uint64_t(dc), 0, 1, G(kData), G(kLen)}).err == darwin::EINVAL_);
          *P<uint32_t>(kLen) = 4;
          check("pathname dgram LOCAL_PEERPID succeeds",
                !call(B_getsockopt, {uint64_t(dc), 0, 2, G(kData), G(kLen)}).err &&
                *P<uint32_t>(kLen) == 4 && *P<int32_t>(kData) == proc::self_pid());
          *P<uint32_t>(kLen) = 4;
          check("pathname dgram LOCAL_PEEREPID succeeds",
                !call(B_getsockopt, {uint64_t(dc), 0, 3, G(kData), G(kLen)}).err &&
                *P<uint32_t>(kLen) == 4 && *P<int32_t>(kData) == proc::self_pid());
          *P<uint32_t>(kLen) = 32;
          check("pathname dgram LOCAL_PEERTOKEN succeeds",
                !call(B_getsockopt, {uint64_t(dc), 0, 6, G(kData), G(kLen)}).err &&
                *P<uint32_t>(kLen) == 32 && *P<int32_t>(kData + 20) == proc::self_pid());

          // connect(len=1) returns EINVAL without disconnecting; connect(AF_INET) returns
          // EAFNOSUPPORT and disconnects.
          memset(gmem + kData, 0, 16);
          check("pathname dgram connect(len=1) returns EINVAL",
                call(B_connect, {uint64_t(dc), G(kData), 1}).err == darwin::EINVAL_);
          *P<uint32_t>(kLen) = 4;
          check("pathname dgram stays connected after connect(len=1)",
                !call(B_getsockopt, {uint64_t(dc), 0, 2, G(kData), G(kLen)}).err &&
                *P<int32_t>(kData) == proc::self_pid());
          darwin_in(kData, htons(12345), htonl(INADDR_LOOPBACK));
          check("pathname dgram connect(AF_INET) returns EAFNOSUPPORT",
                call(B_connect, {uint64_t(dc), G(kData), 16}).err == darwin::EAFNOSUPPORT_);
          *P<uint32_t>(kLen) = 4;
          check("pathname dgram disconnects after connect(AF_INET)",
                call(B_getsockopt, {uint64_t(dc), 0, 2, G(kData), G(kLen)}).err == darwin::ENOTCONN_);

          // Reconnect to ds2.
          check("pathname dgram reconnect to second server succeeds",
                !call(B_connect, {uint64_t(dc), G(kPeer), dlen2}).err);
          *P<uint32_t>(kLen) = 4;
          check("pathname dgram after reconnect LOCAL_PEERPID succeeds",
                !call(B_getsockopt, {uint64_t(dc), 0, 2, G(kData), G(kLen)}).err &&
                *P<int32_t>(kData) == proc::self_pid());
          // Disconnect via AF_UNSPEC.
          memset(gmem + kData, 0, 16);
          gmem[kData] = 16;
          gmem[kData + 1] = 0;  // AF_UNSPEC
          check("pathname dgram disconnect AF_UNSPEC returns ENOENT",
                call(B_connect, {uint64_t(dc), G(kData), 16}).err == darwin::ENOENT_);
          *P<uint32_t>(kLen) = 4;
          check("pathname dgram after disconnect LOCAL_PEERPID returns ENOTCONN",
                call(B_getsockopt, {uint64_t(dc), 0, 2, G(kData), G(kLen)}).err == darwin::ENOTCONN_);
          // Reconnect to ds1, check exited-unreaped server -> ENOTCONN, then close ds1,
          // unlink and rebind a new server at dpath1 -> dc must STILL report ENOTCONN.
          check("pathname dgram reconnect to ds1",
                !call(B_connect, {uint64_t(dc), G(kAddr), dlen1}).err);
          proc::peer_identity_override = true;
          proc::peer_identity_lookup = proc::PeerLookup::kExitedGuest;
          *P<uint32_t>(kLen) = 4;
          check("pathname dgram exited-unreaped server returns ENOTCONN",
                call(B_getsockopt, {uint64_t(dc), 0, 2, G(kData), G(kLen)}).err == darwin::ENOTCONN_);
          proc::peer_identity_override = false;
          proc::peer_identity_lookup = proc::PeerLookup::kLiveGuest;
          trap::net_fd_closed(ds1);
          close(ds1);
          ds1 = -1;
          *P<uint32_t>(kLen) = 4;
          check("pathname dgram after server close returns ENOTCONN",
                call(B_getsockopt, {uint64_t(dc), 0, 2, G(kData), G(kLen)}).err == darwin::ENOTCONN_);
          unlink(dpath1);
          int ds1_new = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
          bool rebound = ds1_new >= 0 && !call(B_bind, {uint64_t(ds1_new), G(kAddr), dlen1}).err;
          check("rebound new dgram server at unlinked path", rebound);
          *P<uint32_t>(kLen) = 4;
          check("pathname dgram stays ENOTCONN after path unlink and rebind",
                call(B_getsockopt, {uint64_t(dc), 0, 2, G(kData), G(kLen)}).err == darwin::ENOTCONN_);
          if (ds1_new >= 0) { trap::net_fd_closed(ds1_new); close(ds1_new); }
        }
        // Pathname SOCK_DGRAM unlink + rebind concurrent with connect() (both pre- and
        // post-host-connect orderings): never publish a replacement server identity.
        for (int mode = 0; mode < 2; ++mode) {
          unlink(dpath_race);
          static char race_path_buf[128];
          static int race_repl_fd = -1;
          snprintf(race_path_buf, sizeof race_path_buf, "%s", dpath_race);
          int ds_orig = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
          race_repl_fd = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
          int dc_race = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
          uint32_t rlen = write_darwin_un(kAddr, dpath_race);
          bool setup_ok = ds_orig >= 0 && race_repl_fd >= 0 && dc_race >= 0 &&
                          !call(B_bind, {uint64_t(ds_orig), G(kAddr), rlen}).err;
          check("dgram rebind-race sockets initialized", setup_ok);
          if (setup_ok) {
            auto do_rebind = [](int) {
              unlink(race_path_buf);
              // Rebind replacement server directly via B_bind so UnixPeerTable records a new
              // Bound generation (different bound_seq and inode) during connect().
              if (race_repl_fd >= 0) {
                uint8_t daddr[106] = {};
                size_t plen = std::min<size_t>(strlen(race_path_buf), 103);
                uint32_t dlen = static_cast<uint32_t>(2 + plen + 1);
                daddr[0] = static_cast<uint8_t>(dlen);
                daddr[1] = 1;
                memcpy(daddr + 2, race_path_buf, plen);
                memcpy(gmem + kPeer, daddr, dlen);
                (void)call(B_bind, {uint64_t(race_repl_fd), G(kPeer), dlen});
              }
            };
            hook_connect_fd.store(dc_race, std::memory_order_release);
            connect_pre_hook = (mode == 0) ? do_rebind : nullptr;
            connect_post_hook = (mode == 1) ? do_rebind : nullptr;
            auto cr = call(B_connect, {uint64_t(dc_race), G(kAddr), rlen});
            hook_connect_fd.store(-1, std::memory_order_release);
            connect_pre_hook = nullptr;
            connect_post_hook = nullptr;
            *P<uint32_t>(kLen) = 4;
            check(mode == 0
                      ? "dgram connect refuses replacement identity on pre-connect unlink+rebind"
                      : "dgram connect refuses replacement identity on post-connect unlink+rebind",
                  !cr.err &&
                  call(B_getsockopt, {uint64_t(dc_race), 0, 2, G(kData), G(kLen)}).err ==
                  darwin::ENOTCONN_);
          }
          if (dc_race >= 0) { trap::net_fd_closed(dc_race); close(dc_race); }
          if (ds_orig >= 0) { trap::net_fd_closed(ds_orig); close(ds_orig); }
          if (race_repl_fd >= 0) { trap::net_fd_closed(race_repl_fd); close(race_repl_fd); }
          unlink(dpath_race);
        }
        if (dc >= 0) { trap::net_fd_closed(dc); close(dc); }
        if (ds1 >= 0) { trap::net_fd_closed(ds1); close(ds1); }
        if (ds2 >= 0) { trap::net_fd_closed(ds2); close(ds2); }

        // Concurrent AF_UNIX SOCK_DGRAM reconnects over dup() aliases must serialize host
        // connect() and peer-state updates so LOCAL_PEERPID always matches the actual receiver.
        {
          static std::mutex dg_mu;
          static std::condition_variable dg_cv;
          static bool dg_entered = false, dg_release = false;
          dg_entered = false;
          dg_release = false;
          char dpath_rc1[128], dpath_rc2[128];
          snprintf(dpath_rc1, sizeof dpath_rc1, "%s/drc1.sock", lp_dir);
          snprintf(dpath_rc2, sizeof dpath_rc2, "%s/drc2.sock", lp_dir);
          unlink(dpath_rc1);
          unlink(dpath_rc2);
          int ready_p[2], stop_p[2], got_p[2];
          if (pipe(ready_p) == 0 && pipe(stop_p) == 0 && pipe(got_p) == 0) {
            uint32_t rc1_len = write_darwin_un(kAddr, dpath_rc1);
            uint32_t rc2_len = write_darwin_un(kPeer, dpath_rc2);
            trap::necp_before_fork(41);
            pid_t ds1_proc = fork();
            if (ds1_proc == 0) {
              proc::tl_guest_pid = 41;
              trap::necp_after_fork(true, true);
              close(ready_p[0]);
              close(stop_p[1]);
              close(got_p[0]);
              int ds1_ch = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
              if (ds1_ch < 0 || call(B_bind, {uint64_t(ds1_ch), G(kAddr), rc1_len}).err) _exit(2);
              (void)write(ready_p[1], "r", 1);
              close(ready_p[1]);
              pollfd pfd{ds1_ch, POLLIN, 0};
              char got = 0;
              if (poll(&pfd, 1, 500) > 0 && read(ds1_ch, &got, 1) == 1)
                (void)write(got_p[1], &got, 1);
              close(got_p[1]);
              char s = 0;
              (void)read(stop_p[0], &s, 1);
              close(stop_p[0]);
              trap::net_fd_closed(ds1_ch);
              close(ds1_ch);
              _exit(0);
            }
            trap::necp_after_fork(ds1_proc >= 0, false);
            close(ready_p[1]);
            close(stop_p[0]);
            close(got_p[1]);
            char rb = 0;
            const bool ds1_ready = ds1_proc > 0 && read(ready_p[0], &rb, 1) == 1;
            int ds2_rc = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
            int dc_rc = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
            int dc_alias = dc_rc >= 0 ? dup(dc_rc) : -1;
            if (dc_alias >= 0) trap::necp_duplicated(dc_rc, dc_alias);
            if (ds1_ready && ds2_rc >= 0 && dc_rc >= 0 && dc_alias >= 0 &&
                !call(B_bind, {uint64_t(ds2_rc), G(kPeer), rc2_len}).err) {
              proc::peer_identity_alt_host_pid = ds1_proc;
              proc::peer_identity_alt_guest_pid = 41;
              hook_connect_fd.store(dc_rc, std::memory_order_release);
              connect_pre_hook = nullptr;
              connect_post_hook = [](int) {
                std::unique_lock<std::mutex> lk(dg_mu);
                dg_entered = true;
                dg_cv.notify_all();
                dg_cv.wait(lk, [] { return dg_release; });
              };
              int e1 = -1, e2 = -1;
              std::atomic<bool> dt2_done{false};
              std::thread dt1([&] {
                e1 = call(B_connect, {uint64_t(dc_rc), G(kAddr), rc1_len}).err;
              });
              {
                std::unique_lock<std::mutex> lk(dg_mu);
                dg_cv.wait(lk, [] { return dg_entered; });
              }
              std::thread dt2([&] {
                e2 = call(B_connect, {uint64_t(dc_alias), G(kPeer), rc2_len}).err;
                dt2_done.store(true, std::memory_order_release);
              });
              std::this_thread::sleep_for(std::chrono::milliseconds(40));
              const bool serialized = !dt2_done.load(std::memory_order_acquire);
              {
                std::lock_guard<std::mutex> lk(dg_mu);
                dg_release = true;
                dg_cv.notify_all();
              }
              dt1.join();
              dt2.join();
              hook_connect_fd.store(-1, std::memory_order_release);
              connect_post_hook = nullptr;
              *P<uint32_t>(kLen) = 4;
              const auto pr = call(B_getsockopt, {uint64_t(dc_rc), 0, 2, G(kData), G(kLen)});
              const int32_t reported_pid = pr.err ? -1 : *P<int32_t>(kData);
              const bool sent = send(dc_rc, "Q", 1, MSG_NOSIGNAL) == 1;
              const bool ds2_got = readable(ds2_rc, 200);
              int actual_pid = -1;
              if (ds2_got) {
                actual_pid = proc::self_pid();
              } else {
                char gb = 0;
                if (read(got_p[0], &gb, 1) == 1 && gb == 'Q') actual_pid = 41;
              }
              check("concurrent dgram reconnects over dup alias serialize and match actual receiver",
                    serialized && !e1 && !e2 && sent && !pr.err && actual_pid == reported_pid);
              proc::peer_identity_alt_host_pid = 0;
              proc::peer_identity_alt_guest_pid = 0;
            } else {
              check("concurrent dgram reconnect test initialized", false);
            }
            (void)write(stop_p[1], "s", 1);
            int cst = 0;
            if (ds1_proc > 0) while (waitpid(ds1_proc, &cst, 0) < 0 && errno == EINTR) {}
            trap::unix_peer_release_process(41);
            if (dc_alias >= 0) { trap::net_fd_closed(dc_alias); close(dc_alias); }
            if (dc_rc >= 0) { trap::net_fd_closed(dc_rc); close(dc_rc); }
            if (ds2_rc >= 0) { trap::net_fd_closed(ds2_rc); close(ds2_rc); }
            close(ready_p[0]);
            close(stop_p[1]);
            close(got_p[0]);
          }
          unlink(dpath_rc1);
          unlink(dpath_rc2);
        }

        // SOCK_DGRAM sendmsg(h.name) with SCM_RIGHTS attaches InFlightRef to guest Bound and
        // releases cleanly on server close or recvmsg().
        for (int mode = 0; mode < 2; ++mode) {
          const auto st_dg0 = trap::unix_peer_debug_stats();
          char dg_path[128];
          snprintf(dg_path, sizeof dg_path, "%s/dg_rights.sock", lp_dir);
          unlink(dg_path);
          int ds_r = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
          int dc_r = static_cast<int>(call(B_socket, {1, SOCK_DGRAM, 0}).v0);
          int payload_dg[2] = {-1, -1};
          uint32_t dg_len = write_darwin_un(kPeer, dg_path);
          if (ds_r >= 0 && dc_r >= 0 && !call(B_bind, {uint64_t(ds_r), G(kPeer), dg_len}).err &&
              make_pair(payload_dg)) {
            gmem[kData] = 'D';
            uint32_t clen = 12 + 4;
            uint32_t hdr[3] = {clen, 0xffff, 1};
            memcpy(gmem + kData + 16, hdr, sizeof hdr);
            memcpy(gmem + kData + 28, &payload_dg[1], 4);
            *P<iovec>(kAddr) = {gmem + kData, 1};
            *P<MsgHeader>(kLen) = {G(kPeer), dg_len, 0, P<iovec>(kAddr), 1, 0, G(kData + 16), clen, 0};
            auto sr = call(B_sendmsg, {uint64_t(dc_r), G(kLen), 0});
            check("dgram sendmsg(h.name) SCM_RIGHTS succeeded", !sr.err);
            trap::net_fd_closed(payload_dg[1]);
            close(payload_dg[1]);
            check("dgram Bound reports queued in-flight rights",
                  trap::unix_fd_has_in_flight_rights(ds_r));
            if (mode == 1) {
              int rfd = -1;
              check("dgram recvmsg receives SCM_RIGHTS from Bound queue",
                    !recv_rights(ds_r, 32, 0, &rfd, nullptr).err && rfd >= 0);
              if (rfd >= 0) { trap::net_fd_closed(rfd); close(rfd); }
            }
            trap::net_fd_closed(ds_r);
            close(ds_r);
            trap::net_fd_closed(dc_r);
            close(dc_r);
            trap::net_fd_closed(payload_dg[0]);
            close(payload_dg[0]);
          } else {
            if (ds_r >= 0) { trap::net_fd_closed(ds_r); close(ds_r); }
            if (dc_r >= 0) { trap::net_fd_closed(dc_r); close(dc_r); }
          }
          unlink(dg_path);
          const auto st_dg1 = trap::unix_peer_debug_stats();
          check(mode == 0
                    ? "dgram sendmsg(h.name) SCM_RIGHTS released on server close"
                    : "dgram sendmsg(h.name) SCM_RIGHTS released on recvmsg",
                st_dg1.in_flight_rights == st_dg0.in_flight_rights &&
                st_dg1.bound == st_dg0.bound && st_dg1.conn == st_dg0.conn &&
                st_dg1.ref_nodes == st_dg0.ref_nodes);
        }

        unlink(spath);
        unlink(spath2);
        unlink(dpath1);
        unlink(dpath2);
        unlink(dpath_race);
        rmdir(lp_dir);
      }

      // 7. PF_SYSTEM (SYSPROTO_CONTROL and Wi-Fi SYSPROTO_EVENT) descriptors must bypass the
      //    AF_UNIX peer-option handler and retain advisory zeroed-buffer behavior (including dup).
      wifi::enabled_stub = true;
      int pfsys_ctl = static_cast<int>(call(B_socket, {32, SOCK_DGRAM, 2}).v0);
      int pfsys_kev = static_cast<int>(call(B_socket, {32, SOCK_DGRAM, 1}).v0);
      wifi::enabled_stub = false;
      int pfsys_ctl_dup = pfsys_ctl >= 0 ? dup(pfsys_ctl) : -1;
      int pfsys_kev_dup = pfsys_kev >= 0 ? dup(pfsys_kev) : -1;
      if (pfsys_ctl_dup >= 0) trap::necp_duplicated(pfsys_ctl, pfsys_ctl_dup);
      if (pfsys_kev_dup >= 0) trap::necp_duplicated(pfsys_kev, pfsys_kev_dup);
      check("PF_SYSTEM control and event sockets opened",
            pfsys_ctl >= 0 && pfsys_kev >= 0 && pfsys_ctl_dup >= 0 && pfsys_kev_dup >= 0);
      for (int pfd : {pfsys_ctl, pfsys_ctl_dup, pfsys_kev, pfsys_kev_dup}) {
        if (pfd < 0) continue;
        for (int opt : {1, 2, 3, 6}) {
          memset(gmem + kData, 0x55, 76);
          *P<uint32_t>(kLen) = 76;
          auto gr = call(B_getsockopt, {uint64_t(pfd), 0, uint64_t(opt), G(kData), G(kLen)});
          bool all_zero = true;
          for (size_t i = 0; i < 76; ++i) all_zero &= (gmem[kData + i] == 0);
          check("PF_SYSTEM SOL_LOCAL getsockopt keeps advisory zeroed success",
                !gr.err && all_zero);
          check("PF_SYSTEM SOL_LOCAL setsockopt keeps advisory success",
                !call(B_setsockopt, {uint64_t(pfd), 0, uint64_t(opt), G(kData), 4}).err);
        }
      }
      for (int pfd : {pfsys_ctl_dup, pfsys_ctl, pfsys_kev_dup, pfsys_kev}) {
        if (pfd >= 0) { trap::net_fd_closed(pfd); close(pfd); }
      }
      if (wifi::kev_peer_fd >= 0) { close(wifi::kev_peer_fd); wifi::kev_peer_fd = -1; }
    }
    proc::cred() = saved_cred;

    proc::peer_identity_override = false;
    proc::peer_identity_lookup = proc::PeerLookup::kLiveGuest;
    trap::audit_identity_stub = {100000, -1};
    close(sp[0]); close(sp[1]);
    close(dp[0]); close(dp[1]);
    close(unconn_s); close(unconn_d);
  }

  if (failures) {
    fprintf(stderr, "socktest: %d failed\n", failures);
    return 1;
  }
  printf("socktest: all ok\n");
  return 0;
}

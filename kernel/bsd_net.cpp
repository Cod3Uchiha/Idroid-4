// SPDX-License-Identifier: GPL-3.0-or-later

// Darwin Internet sockets and Network.framework's network path queries.
#ifdef __ANDROID__
#include <android/api-level.h>
#endif
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <linux/errqueue.h>
#include <linux/filter.h>
#include <linux/tcp.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <charconv>
#include <climits>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "bluetooth_audio.h"
#include "commpage.h"
#include "darwin.h"
#include "fsevents.h"
#include "gen/trap_names.inc"
#include "identity.h"
#include "kevent.h"
#include "log.h"
#include "proc.h"
#include "threads.h"
#include "torch.h"
#include "wifi.h"
#include "memobj.h"
#include "network_route.h"
#include "path.h"
#include "shm.h"
#include "tcp_endpoints.h"
#include "trap.h"
#include "vm.h"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::trap {
bool net_route_fd(int fd);
bool net_lo_reconnect(int fd);
bool net_ctl_fd(int fd);
bool local_dgram(int fd);
Sys net_ctl_write(int fd, const void* buf, size_t len);

// NetworkLink writes Inet6Address.getHostAddress(), whose zone can be a
// decimal host interface index or an interface name.
uint32_t dns_scope_id(const char* zone) {
  const char* end = zone + strlen(zone);
  unsigned index = 0;
  auto [ptr, ec] = std::from_chars(zone, end, index);
  if (ptr != end) return if_nametoindex(zone);
  return ec == std::errc{} && index <= INT_MAX ? index : 0;
}

namespace { bool dns_publisher_alive(); }

// Android publishes LinkProperties independently of the socket's route.
// During a handover, never take another source's gateway or transport.
NetworkRoute network_route() {
  NetworkRoute route{net_ipv4_source()};
  if (!route.addr || !dns_publisher_alive()) return route;
  char file[path::kMax + 32];
  int flen = snprintf(file, sizeof file, "%s/../network-v4", path::root());
  if (flen < 0 || static_cast<size_t>(flen) >= sizeof file) return route;
  if (FILE* f = fopen(file, "rb")) {
    uint32_t entry[4];
    while (fread(entry, sizeof entry, 1, f) == 1) {
      if (entry[0] != route.addr) continue;
      route.mask = entry[1];
      route.gateway = entry[2];
      route.flags = ntohl(entry[3]);
      route.published = true;
      break;
    }
    fclose(f);
  }
  return route;
}

namespace {
using namespace idroid::gen;
namespace d = idroid::darwin;

Sys host(long r) { return r < 0 ? Sys::fail(d::err(errno)) : Sys::ok(static_cast<uint64_t>(r)); }

bool zero_guest(uint64_t dst, size_t n) {
  static constexpr uint8_t kZeros[256] = {};
  while (n > 0) {
    size_t chunk = std::min(n, sizeof kZeros);
    if (!copy_out(dst, kZeros, chunk)) return false;
    dst += chunk;
    n -= chunk;
  }
  return true;
}

bool probe_read_guest(uint64_t src, size_t n) {
  uint8_t tmp[256];
  while (n > 0) {
    size_t chunk = std::min(n, sizeof tmp);
    if (!copy_in(tmp, src, chunk)) return false;
    src += chunk;
    n -= chunk;
  }
  return true;
}

Sys host_setsockopt_guest(int fd, int level, int opt, uint64_t val_addr, uint64_t val_len) {
  if (!val_len) return host(setsockopt(fd, level, opt, nullptr, 0));
  if (val_len <= 4096) {
    uint8_t buf[4096];
    if (!copy_in(buf, val_addr, val_len)) return Sys::fail(d::EFAULT_);
    return host(setsockopt(fd, level, opt, buf, static_cast<socklen_t>(val_len)));
  }
  if (!vm::range_in_guest(val_addr, val_len)) return Sys::fail(d::EFAULT_);
  return host(setsockopt(fd, level, opt, reinterpret_cast<const void*>(val_addr),
                         static_cast<socklen_t>(val_len)));
}

Sys host_getsockopt_guest(int fd, int level, int opt, uint64_t val_addr, uint64_t len_addr) {
  socklen_t len = 0;
  if (!copy_in(&len, len_addr, sizeof len)) return Sys::fail(d::EFAULT_);
  if (!len) {
    if (getsockopt(fd, level, opt, nullptr, &len) < 0) return Sys::fail(d::err(errno));
    if (!copy_out(len_addr, &len, sizeof len)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (len <= 4096) {
    uint8_t buf[4096] = {};
    socklen_t orig = len;
    if (getsockopt(fd, level, opt, buf, &len) < 0) return Sys::fail(d::err(errno));
    socklen_t to_write = std::min(len, orig);
    if (to_write && !copy_out(val_addr, buf, to_write)) return Sys::fail(d::EFAULT_);
    if (!copy_out(len_addr, &len, sizeof len)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (!vm::range_in_guest(val_addr, len)) return Sys::fail(d::EFAULT_);
  (void)memobj::prepare_write(val_addr, len);
  if (getsockopt(fd, level, opt, reinterpret_cast<void*>(val_addr), &len) < 0)
    return Sys::fail(d::err(errno));
  if (!copy_out(len_addr, &len, sizeof len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

constexpr uint32_t kInterfaceIndex = 4;
constexpr int kIpOutIf = 0x25e0;

// Darwin ancillary / socket-option flags tracked per open socket description (shared across dup).
// Origins: XNU bsd/sys/socket.h, bsd/netinet/in.h, bsd/netinet6/in6.h, bsd/netinet/icmp6.h.
constexpr uint8_t kRecvIpPktInfo = 1u << 0;      // IP_PKTINFO (26)
constexpr uint8_t kRecvIpDstAddr = 1u << 1;      // IP_RECVDSTADDR (7)
constexpr uint8_t kRecvIpIf = 1u << 2;           // IP_RECVIF (20)
constexpr uint8_t kRecvIpv6PktInfo = 1u << 3;    // IPV6_RECVPKTINFO (61) / IPV6_PKTINFO (46)
constexpr uint8_t kRecvIpv62292Pkt = 1u << 4;    // IPV6_2292PKTINFO (19)
constexpr uint8_t kRecvIpv6HopLimit = 1u << 5;   // IPV6_RECVHOPLIMIT (37)
constexpr uint8_t kRecvIpv62292Hop = 1u << 6;    // IPV6_2292HOPLIMIT (20)

constexpr uint8_t kGuestReuseAddr = 1u << 0;     // SO_REUSEADDR (0x0004)
constexpr uint8_t kGuestReusePort = 1u << 1;     // SO_REUSEPORT (0x0200)
constexpr uint8_t kGuestReuseTracked = 1u << 2;  // reuse bits initialized for this fd

constexpr int kInertBits = 65536;
constexpr uint32_t kNstatCtlId = 2;
std::atomic<uint64_t> g_inert_ctl[kInertBits / 64];
// Fast-path bit for TCP stream sockets created locally that have not yet started a
// connection, so write()/writev() can return ENOTCONN without hitting Linux EPIPE+SIGPIPE.
std::atomic<uint64_t> g_tcp_unconnected[kInertBits / 64];
// 2-bit classification per fd: 0 = unknown (live probe), 1 = non-local-dgram, 2 = AF_UNIX SOCK_DGRAM.
constexpr uint64_t kLocalDgramUnknown = 0;
constexpr uint64_t kLocalDgramOther = 1;
constexpr uint64_t kLocalDgramUnix = 2;
std::atomic<uint64_t> g_local_dgram_state[kInertBits / 32];

bool local_dgram_probe(int fd) {
  int v = 0;
  socklen_t n = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &n) != 0 || v != SOCK_DGRAM) return false;
  n = sizeof v;
  return getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &v, &n) == 0 && v == AF_UNIX;
}

void set_local_dgram_state(int fd, uint64_t state) {
  if (fd < 0 || fd >= kInertBits) return;
  const unsigned shift = static_cast<unsigned>(fd & 31) * 2;
  const uint64_t mask = 3ull << shift;
  const uint64_t val = (state & 3ull) << shift;
  auto& slot = g_local_dgram_state[fd >> 5];
  uint64_t cur = slot.load(std::memory_order_relaxed);
  while (!slot.compare_exchange_weak(cur, (cur & ~mask) | val,
                                     std::memory_order_release,
                                     std::memory_order_relaxed)) {}
}

void set_local_dgram(int fd, bool v) {
  set_local_dgram_state(fd, v ? kLocalDgramUnix : kLocalDgramOther);
}

void clear_local_dgram(int fd) {
  set_local_dgram_state(fd, kLocalDgramUnknown);
}

void set_tcp_unconnected(int fd, bool v) {
  if (fd < 0 || fd >= kInertBits) return;
  const uint64_t bit = 1ull << (fd & 63);
  if (v) g_tcp_unconnected[fd >> 6].fetch_or(bit, std::memory_order_release);
  else g_tcp_unconnected[fd >> 6].fetch_and(~bit, std::memory_order_release);
}

bool is_tcp_unconnected_bit(int fd) {
  return fd >= 0 && fd < kInertBits &&
         (g_tcp_unconnected[fd >> 6].load(std::memory_order_acquire) & (1ull << (fd & 63))) != 0;
}

// 1-bit per fd tracking AF_UNIX socket descriptors (including dup aliases created
// before bind/connect) so blocking read/readv/recvfrom/recvmsg always receive SCM_RIGHTS.
std::atomic<uint64_t> g_unix_carrier_bits[kInertBits / 64];

bool unix_carrier_bit(int fd) {
  if (fd < 0 || fd >= kInertBits) return false;
  return (g_unix_carrier_bits[fd >> 6].load(std::memory_order_acquire) &
          (1ull << (fd & 63))) != 0;
}

void set_unix_carrier(int fd, bool v) {
  if (fd < 0 || fd >= kInertBits) return;
  const uint64_t bit = 1ull << (fd & 63);
  auto& word = g_unix_carrier_bits[fd >> 6];
  if (v) word.fetch_or(bit, std::memory_order_release);
  else word.fetch_and(~bit, std::memory_order_release);
}

struct StatusLockGuard {
  shm::Lock* lock = g_status_lock;
  StatusLockGuard() {
    if (lock) lock->lock();
  }
  ~StatusLockGuard() {
    if (lock) lock->unlock();
  }
  StatusLockGuard(const StatusLockGuard&) = delete;
  StatusLockGuard& operator=(const StatusLockGuard&) = delete;
};

struct IcmpProbe {
  uint64_t order = 0;
  uint16_t guest_id = 0;       // network byte order as sent by guest
  uint16_t seq = 0;            // network byte order as sent by guest
  uint32_t dst_ip = 0;         // network byte order IPv4 destination
  uint8_t dst_ip6[16]{};       // network byte order IPv6 destination
  uint16_t orig_icmp_len = 8;  // original ICMP Echo length (>= 8)
  uint8_t ttl = 64;            // per-probe TTL
  uint8_t data_len = 0;        // prefix bytes stored in data[]
  uint8_t data[24]{};          // Echo payload prefix after 8-byte ICMP header
  bool is_v6 = false;
  bool active = false;
};

struct IcmpState {
  uint16_t guest_id = 0;
  uint16_t last_seq = 0;
  uint32_t last_dst_ip = 0;
  uint8_t last_ttl = 64;
  uint64_t next_order = 1;
  IcmpProbe probes[32]{};
  // Cached error-queue packet preserved across MSG_PEEK (Linux ip_recv_error dequeues on peek).
  bool has_peeked_err = false;
  bool has_peeked_err_peer = false;
  uint8_t peeked_err_pkt[56]{};
  size_t peeked_err_len = 0;
  sockaddr_in peeked_err_peer{};
};

struct SocketMeta {
  std::atomic<uint8_t> recv_cmsg_mask{0};
  std::atomic<uint8_t> reuse_mask{0};
  std::atomic<bool> is_icmp_v4{false};
  std::atomic<bool> is_icmp_v6{false};
  std::atomic<bool> hdrincl{false};
  // A Darwin AF_MULTIPATH socket, carried by a dual-stack TCP socket (open_socket).
  std::atomic<bool> multipath{false};
  // Set once connect()/accept() starts or establishes a connection on this socket so
  // finish_socket_epipe() distinguishes never-connected TCP sockets (XNU ENOTCONN) from
  // broken established or refused TCP sockets (EPIPE + SIGPIPE).
  std::atomic<bool> connect_attempted{false};
  // Emulated Darwin PF_SYSTEM (SYSPROTO_EVENT / SYSPROTO_CONTROL) backed by host AF_UNIX.
  std::atomic<bool> is_pf_system{false};
  // Guest AF_UNIX peer-identity lifecycle markers (checked on close / shutdown / fork / SCM_RIGHTS).
  // Non-zero unix_bound_seq / unix_conn_seq means this SocketMeta owns 1 shared ref in UnixPeerTable.
  std::atomic<uint64_t> unix_sock_dev{0};
  std::atomic<uint64_t> unix_sock_ino{0};
  std::atomic<uint32_t> unix_bound_idx{0};
  std::atomic<uint64_t> unix_bound_seq{0};
  std::atomic<uint32_t> unix_conn_idx{0};
  std::atomic<uint64_t> unix_conn_seq{0};
  std::atomic<bool> self_shutdown_wr{false};
  std::atomic<uint64_t> carplay{0};  // bound (epoch, peer) for the sender's dedicated sockets
  std::atomic<bool> carplay_callback{false};  // an ephemeral port bound on the scoped address
  // SO_SNDBUF, SO_RCVBUF as the guest set them (0: never set; socket_buffer).
  std::atomic<int32_t> buf_size[2]{};
  // SO_SNDLOWAT, SO_RCVLOWAT as XNU keeps them (0: never set; socket_lowat).
  std::atomic<int32_t> lowat[2]{};
  // Allocated only for ICMPv4/ICMPv6 sockets; guarded by g_meta_lock (also held across fork).
  std::unique_ptr<IcmpState> icmp;
};

std::mutex g_meta_lock;
std::vector<std::shared_ptr<SocketMeta>> g_fd_meta;
std::atomic<bool> g_has_meta{false};
// Private FD_CLOEXEC duplicates held by fileport::owned across in-place guest execve().
// Guarded by g_meta_lock (never call fileport::* while holding g_meta_lock).
std::vector<int> g_fileport_owned_fds;
// Temporary pinned duplicates created by UnixRightsGuard while sendmsg() is in flight,
// so a concurrent fork's child closes them immediately in necp_after_fork().
// Guarded by g_meta_lock.
std::vector<int> g_pinned_rights_fds;

std::shared_ptr<SocketMeta> socket_meta_locked(int fd, bool create) {
  if (fd < 0 || fd >= kInertBits) return nullptr;
  if (static_cast<size_t>(fd) >= g_fd_meta.size()) {
    if (!create) return nullptr;
    g_fd_meta.resize(static_cast<size_t>(fd) + 1);
  }
  if (!g_fd_meta[fd] && create) {
    g_fd_meta[fd] = std::make_shared<SocketMeta>();
    g_has_meta.store(true, std::memory_order_release);
  }
  return g_fd_meta[fd];
}

std::shared_ptr<SocketMeta> socket_meta(int fd, bool create) {
  if (fd < 0 || fd >= kInertBits) return nullptr;
  if (!create && !g_has_meta.load(std::memory_order_acquire)) return nullptr;
  std::lock_guard<std::mutex> hold(g_meta_lock);
  return socket_meta_locked(fd, create);
}

std::shared_ptr<SocketMeta> meta_install_fresh(int fd, bool create) {
  set_tcp_unconnected(fd, false);
  if (fd < 0 || fd >= kInertBits) return nullptr;
  if (!create && !g_has_meta.load(std::memory_order_acquire)) return nullptr;
  std::lock_guard<std::mutex> hold(g_meta_lock);
  if (static_cast<size_t>(fd) >= g_fd_meta.size()) {
    if (!create) return nullptr;
    g_fd_meta.resize(static_cast<size_t>(fd) + 1);
  }
  if (create) {
    auto m = std::make_shared<SocketMeta>();
    g_fd_meta[fd] = m;
    set_unix_carrier(fd, false);
    g_has_meta.store(true, std::memory_order_release);
    return m;
  }
  g_fd_meta[fd].reset();
  set_unix_carrier(fd, false);
  return nullptr;
}

void meta_close(int fd) {
  set_tcp_unconnected(fd, false);
  if (!g_has_meta.load(std::memory_order_acquire) || fd < 0) return;
  std::lock_guard<std::mutex> hold(g_meta_lock);
  set_unix_carrier(fd, false);
  if (static_cast<size_t>(fd) < g_fd_meta.size()) g_fd_meta[fd].reset();
}

void meta_duplicate(int from, int to) {
  if (from == to || from < 0 || to < 0 || from >= kInertBits || to >= kInertBits) return;
  std::lock_guard<std::mutex> hold(g_meta_lock);
  size_t need = static_cast<size_t>(std::max(from, to)) + 1;
  if (g_fd_meta.size() < need) g_fd_meta.resize(need);
  if (!g_fd_meta[from]) {
    g_fd_meta[from] = std::make_shared<SocketMeta>();
  }
  g_fd_meta[to] = g_fd_meta[from];
  const bool carrier =
      unix_carrier_bit(from) ||
      g_fd_meta[to]->unix_bound_seq.load(std::memory_order_acquire) != 0 ||
      g_fd_meta[to]->unix_conn_seq.load(std::memory_order_acquire) != 0;
  set_unix_carrier(to, carrier);
  g_has_meta.store(true, std::memory_order_release);
}

bool is_icmp_v4_fd(int fd) {
  auto m = socket_meta(fd, false);
  return m && m->is_icmp_v4.load(std::memory_order_acquire);
}

bool is_icmp_v6_fd(int fd) {
  auto m = socket_meta(fd, false);
  return m && m->is_icmp_v6.load(std::memory_order_acquire);
}

bool is_multipath_fd(int fd) {
  auto m = socket_meta(fd, false);
  return m && m->multipath.load(std::memory_order_acquire);
}

bool is_pf_system_fd(int fd) {
  auto m = socket_meta(fd, false);
  return m && m->is_pf_system.load(std::memory_order_acquire);
}

void icmp_set_hdrincl(int fd, bool on) {
  if (auto m = socket_meta(fd, true)) m->hdrincl.store(on, std::memory_order_release);
}

bool icmp_get_hdrincl(int fd) {
  auto m = socket_meta(fd, false);
  return m && m->hdrincl.load(std::memory_order_acquire);
}

uint8_t get_recv_cmsg_mask(int fd) {
  auto m = socket_meta(fd, false);
  return m ? m->recv_cmsg_mask.load(std::memory_order_relaxed) : 0;
}

void set_recv_cmsg_bit(int fd, uint8_t bit, bool on) {
  if (auto m = socket_meta(fd, true)) {
    if (on) m->recv_cmsg_mask.fetch_or(bit, std::memory_order_relaxed);
    else m->recv_cmsg_mask.fetch_and(static_cast<uint8_t>(~bit), std::memory_order_relaxed);
  }
}

uint8_t get_reuse_mask(int fd) {
  if (auto m = socket_meta(fd, false)) {
    uint8_t cur = m->reuse_mask.load(std::memory_order_acquire);
    if (cur & kGuestReuseTracked) return cur;
  }
  // Descriptor was not opened via open_socket (e.g. received via SCM_RIGHTS) or not yet set:
  // seed tracked reuse state from the live host socket so SO_REUSEADDR is preserved.
  int h_addr = 0, h_port = 0;
  socklen_t hl = sizeof h_addr;
  (void)getsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &h_addr, &hl);
  hl = sizeof h_port;
  (void)getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &h_port, &hl);
  uint8_t seeded = kGuestReuseTracked |
                   (h_addr ? kGuestReuseAddr : 0) |
                   (h_port ? kGuestReusePort : 0);
  if (auto m = socket_meta(fd, false)) {
    uint8_t expected = m->reuse_mask.load(std::memory_order_acquire);
    while (!(expected & kGuestReuseTracked)) {
      if (m->reuse_mask.compare_exchange_weak(expected, seeded, std::memory_order_acq_rel))
        return seeded;
    }
    return expected;
  }
  return seeded;
}

void set_reuse_mask(int fd, uint8_t mask) {
  if (auto m = socket_meta(fd, true)) {
    m->reuse_mask.store(static_cast<uint8_t>(mask | kGuestReuseTracked), std::memory_order_release);
  }
}

IcmpState& ensure_icmp_locked(SocketMeta& m) {
  if (!m.icmp) m.icmp = std::make_unique<IcmpState>();
  return *m.icmp;
}

uint16_t rfc1071_checksum(const uint8_t* data, size_t len) {
  uint32_t sum = 0;
  size_t i = 0;
  for (; i + 1 < len; i += 2) {
    uint16_t word = 0;
    memcpy(&word, data + i, 2);
    sum += word;
  }
  if (i < len) {
    uint16_t tail = data[i];
    sum += tail;
  }
  while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
  return static_cast<uint16_t>(~sum);
}

// RFC 1624 incremental ones'-complement checksum update when replacing old_w with new_w.
uint16_t rfc1624_update(uint16_t old_csum, uint16_t old_w, uint16_t new_w) {
  uint32_t sum = static_cast<uint16_t>(~old_csum);
  sum += static_cast<uint16_t>(~old_w);
  sum += new_w;
  while (sum >> 16) sum = (sum & 0xffffu) + (sum >> 16);
  uint16_t res = static_cast<uint16_t>(~sum);
  return res == 0 ? 0xffffu : res;
}

void icmp6_note_send(int fd, const uint8_t* buf, size_t len,
                     const sockaddr* dst, socklen_t dst_len) {
  // XNU bsd/netinet/icmp6.h: ICMP6_ECHO_REQUEST == 128, icmp6_id at +4, icmp6_seq at +6.
  if (len < 8 || !buf || buf[0] != 128) return;
  uint16_t gid = 0, gseq = 0;
  memcpy(&gid, buf + 4, 2);
  memcpy(&gseq, buf + 6, 2);
  uint8_t dst6[16]{};
  bool have_dst6 = false;
  if (dst && dst_len >= sizeof(sockaddr_in6) && dst->sa_family == AF_INET6) {
    memcpy(dst6, &reinterpret_cast<const sockaddr_in6*>(dst)->sin6_addr, 16);
    have_dst6 = true;
  } else {
    sockaddr_in6 peer{};
    socklen_t pl = sizeof peer;
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &pl) == 0 && peer.sin6_family == AF_INET6) {
      memcpy(dst6, &peer.sin6_addr, 16);
      have_dst6 = true;
    }
  }
  if (auto m = socket_meta(fd, false)) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    IcmpState& st = ensure_icmp_locked(*m);
    st.guest_id = gid;
    size_t slot = 0;
    uint64_t oldest = UINT64_MAX;
    for (size_t i = 0; i < std::size(st.probes); ++i) {
      if (!st.probes[i].active) { slot = i; break; }
      if (st.probes[i].order < oldest) { oldest = st.probes[i].order; slot = i; }
    }
    IcmpProbe& pr = st.probes[slot];
    pr = IcmpProbe{};
    pr.order = st.next_order++;
    pr.guest_id = gid;
    pr.seq = gseq;
    pr.is_v6 = true;
    if (have_dst6) memcpy(pr.dst_ip6, dst6, 16);
    pr.active = true;
  }
}

void icmp6_fixup_reply_header(int fd, uint8_t hdr[8],
                              const sockaddr* peer, socklen_t peer_len, int flags) {
  // XNU bsd/netinet/icmp6.h: ICMP6_ECHO_REPLY == 129, icmp6_cksum at +2, icmp6_id at +4, icmp6_seq at +6.
  if (hdr[0] != 129) return;
  auto m = socket_meta(fd, false);
  if (!m) return;
  uint16_t rseq = 0;
  memcpy(&rseq, hdr + 6, 2);
  uint8_t src6[16]{};
  bool have_src6 = false;
  if (peer && peer_len >= sizeof(sockaddr_in6) && peer->sa_family == AF_INET6) {
    memcpy(src6, &reinterpret_cast<const sockaddr_in6*>(peer)->sin6_addr, 16);
    have_src6 = true;
  } else {
    sockaddr_in6 p6{};
    socklen_t pl = sizeof p6;
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&p6), &pl) == 0 && p6.sin6_family == AF_INET6) {
      memcpy(src6, &p6.sin6_addr, 16);
      have_src6 = true;
    }
  }
  uint16_t want_id = 0;
  {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    if (!m->icmp) return;
    IcmpState& st = *m->icmp;
    want_id = st.guest_id;
    int best = -1;
    int best_rank = 0;  // 2: seq + peer addr, 1: seq
    uint64_t best_order = UINT64_MAX;
    for (size_t i = 0; i < std::size(st.probes); ++i) {
      const IcmpProbe& pr = st.probes[i];
      if (!pr.active || !pr.is_v6 || pr.seq != rseq) continue;
      bool addr_ok = have_src6 && memcmp(pr.dst_ip6, src6, 16) == 0;
      int rank = addr_ok ? 2 : 1;
      if (rank > best_rank || (rank == best_rank && pr.order < best_order)) {
        best = static_cast<int>(i);
        best_rank = rank;
        best_order = pr.order;
      }
    }
    if (best >= 0) {
      want_id = st.probes[best].guest_id;
      if (!(flags & MSG_PEEK)) st.probes[best].active = false;
    }
  }
  uint16_t old_csum = 0, old_id = 0;
  memcpy(&old_csum, hdr + 2, 2);
  memcpy(&old_id, hdr + 4, 2);
  if (old_id != want_id) {
    uint16_t new_csum = rfc1624_update(old_csum, old_id, want_id);
    memcpy(hdr + 2, &new_csum, 2);
    memcpy(hdr + 4, &want_id, 2);
  }
}

void write_ipv4_hdr(uint8_t* hdr, uint16_t total_len, uint8_t ttl, uint32_t src_be, uint32_t dst_be) {
  memset(hdr, 0, 20);
  hdr[0] = 0x45;
  uint16_t tot_be = htons(total_len);
  memcpy(hdr + 2, &tot_be, 2);
  hdr[8] = ttl ? ttl : 64;
  hdr[9] = IPPROTO_ICMP;
  memcpy(hdr + 12, &src_be, 4);
  memcpy(hdr + 16, &dst_be, 4);
  uint16_t csum = rfc1071_checksum(hdr, 20);
  memcpy(hdr + 10, &csum, 2);
}

ssize_t icmp_send_packet(int fd, const uint8_t* buf, size_t len, int flags,
                         const sockaddr* dst, socklen_t dst_len,
                         const std::vector<uint8_t>* extra_cmsg = nullptr) {
  const uint8_t* payload = buf;
  size_t plen = len;
  bool stripped_ip = false;
  uint8_t hdr_ttl = 0;
  uint32_t hdr_dst_ip = 0;
  if (plen >= 28 && (payload[0] & 0xf0) == 0x40) {
    size_t ihl = static_cast<size_t>(payload[0] & 0x0f) * 4;
    if (ihl >= 20 && ihl + 8 <= plen && payload[9] == IPPROTO_ICMP) {
      hdr_ttl = payload[8];
      memcpy(&hdr_dst_ip, payload + 16, 4);
      payload += ihl;
      plen -= ihl;
      stripped_ip = true;
    }
  }
  sockaddr_in synth_dst{};
  if ((!dst || dst_len < sizeof(sockaddr_in)) && hdr_dst_ip != 0) {
    synth_dst.sin_family = AF_INET;
    synth_dst.sin_addr.s_addr = hdr_dst_ip;
    dst = reinterpret_cast<const sockaddr*>(&synth_dst);
    dst_len = sizeof synth_dst;
  }
  uint32_t dst_ip = 0;
  if (dst && dst_len >= sizeof(sockaddr_in) && dst->sa_family == AF_INET) {
    dst_ip = reinterpret_cast<const sockaddr_in*>(dst)->sin_addr.s_addr;
  } else {
    sockaddr_in peer{};
    socklen_t pl = sizeof peer;
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &pl) == 0 && peer.sin_family == AF_INET)
      dst_ip = peer.sin_addr.s_addr;
  }
  std::vector<uint8_t> cbuf;
  bool has_ttl_cmsg = false;
  uint8_t cmsg_ttl = 0;
  if (extra_cmsg && !extra_cmsg->empty()) {
    cbuf = *extra_cmsg;
    msghdr tmp{};
    tmp.msg_control = cbuf.data();
    tmp.msg_controllen = cbuf.size();
    for (cmsghdr* c = CMSG_FIRSTHDR(&tmp); c; c = CMSG_NXTHDR(&tmp, c)) {
      if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL) {
        has_ttl_cmsg = true;
        if (c->cmsg_len >= CMSG_LEN(sizeof(int))) {
          int t = 0;
          memcpy(&t, CMSG_DATA(c), sizeof t);
          if (t > 0 && t <= 255) cmsg_ttl = static_cast<uint8_t>(t);
        }
      }
    }
  }
  uint8_t effective_ttl = cmsg_ttl ? cmsg_ttl : hdr_ttl;
  if (!effective_ttl) {
    int sock_ttl = 64;
    socklen_t sl = sizeof sock_ttl;
    if (getsockopt(fd, IPPROTO_IP, IP_TTL, &sock_ttl, &sl) == 0 && sock_ttl > 0 && sock_ttl <= 255)
      effective_ttl = static_cast<uint8_t>(sock_ttl);
    else
      effective_ttl = 64;
  }
  if (plen >= 8) {
    uint16_t gid = 0, gseq = 0;
    memcpy(&gid, payload + 4, 2);
    memcpy(&gseq, payload + 6, 2);
    if (auto m = socket_meta(fd, false)) {
      std::lock_guard<std::mutex> hold(g_meta_lock);
      IcmpState& st = ensure_icmp_locked(*m);
      st.guest_id = gid;
      st.last_seq = gseq;
      st.last_ttl = effective_ttl;
      if (dst_ip) st.last_dst_ip = dst_ip;
      size_t slot = 0;
      uint64_t oldest = UINT64_MAX;
      for (size_t i = 0; i < std::size(st.probes); ++i) {
        if (!st.probes[i].active) { slot = i; break; }
        if (st.probes[i].order < oldest) { oldest = st.probes[i].order; slot = i; }
      }
      IcmpProbe& pr = st.probes[slot];
      pr = IcmpProbe{};
      pr.order = st.next_order++;
      pr.guest_id = gid;
      pr.seq = gseq;
      pr.dst_ip = dst_ip;
      pr.orig_icmp_len = static_cast<uint16_t>(std::min<size_t>(plen, 65507u));
      pr.ttl = effective_ttl;
      pr.data_len = static_cast<uint8_t>(std::min<size_t>(plen - 8, sizeof pr.data));
      if (pr.data_len) memcpy(pr.data, payload + 8, pr.data_len);
      pr.is_v6 = false;
      pr.active = true;
    }
  }

  iovec iov{const_cast<uint8_t*>(payload), plen};
  if (stripped_ip && hdr_ttl > 0 && !has_ttl_cmsg) {
    size_t old_sz = cbuf.size();
    cbuf.resize(old_sz + CMSG_SPACE(sizeof(int)), 0);
    auto* c = reinterpret_cast<cmsghdr*>(cbuf.data() + old_sz);
    c->cmsg_level = IPPROTO_IP;
    c->cmsg_type = IP_TTL;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    int ttl_val = hdr_ttl;
    memcpy(CMSG_DATA(c), &ttl_val, sizeof ttl_val);
  }
  msghdr msg{};
  msg.msg_name = const_cast<sockaddr*>(dst);
  msg.msg_namelen = dst ? dst_len : 0;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  if (!cbuf.empty()) {
    msg.msg_control = cbuf.data();
    msg.msg_controllen = cbuf.size();
  }
  ssize_t r = sendmsg(fd, &msg, flags);
  if (r >= 0 && stripped_ip) return static_cast<ssize_t>(len);
  return r;
}

ssize_t synthesize_icmp_err_packet(int fd, uint8_t ee_type, uint8_t ee_code, uint32_t off_ip,
                                   uint32_t orig_dst_ip, const uint8_t* err_payload,
                                   size_t err_payload_len, bool peek, uint8_t* dst_buf,
                                   size_t dst_cap, bool* truncated_out) {
  uint16_t match_id = 0, match_seq = 0, match_icmp_len = 8;
  uint32_t match_dst = orig_dst_ip;
  uint8_t match_ttl = 1;
  // Linux ping_err passes the original 8-byte ICMP Echo header followed by any quoted payload.
  const bool has_quoted_hdr =
      (err_payload && err_payload_len >= 8 && err_payload[0] == 8 /*ICMP_ECHO*/ && err_payload[1] == 0);
  uint16_t quoted_seq = 0;
  const uint8_t* quoted_data = nullptr;
  size_t quoted_data_len = 0;
  if (has_quoted_hdr) {
    memcpy(&quoted_seq, err_payload + 6, 2);
    quoted_data = err_payload + 8;
    quoted_data_len = err_payload_len - 8;
  } else if (err_payload && err_payload_len > 0) {
    quoted_data = err_payload;
    quoted_data_len = err_payload_len;
  }
  if (auto m = socket_meta(fd, false)) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    if (m->icmp) {
      IcmpState& st = *m->icmp;
      match_id = st.guest_id;
      match_seq = has_quoted_hdr ? quoted_seq : st.last_seq;
      if (!match_dst) match_dst = st.last_dst_ip;
      match_ttl = st.last_ttl ? st.last_ttl : 1;

      // Match the oldest outstanding probe consistent with the error queue's quoted ICMP header,
      // payload, and destination.
      int best = -1;
      int best_rank = 0;
      uint64_t best_order = UINT64_MAX;
      for (size_t i = 0; i < std::size(st.probes); ++i) {
        const IcmpProbe& pr = st.probes[i];
        if (!pr.active || pr.is_v6) continue;
        bool seq_ok = has_quoted_hdr && (pr.seq == quoted_seq);
        bool dst_ok = (!orig_dst_ip || pr.dst_ip == orig_dst_ip);
        bool pay_ok = false;
        if (quoted_data && quoted_data_len > 0 && pr.data_len > 0) {
          size_t cmp_n = std::min<size_t>(quoted_data_len, pr.data_len);
          pay_ok = (memcmp(pr.data, quoted_data, cmp_n) == 0);
        }
        int rank = 0;
        if (seq_ok && dst_ok && pay_ok) rank = 6;
        else if (seq_ok && pay_ok) rank = 5;
        else if (seq_ok && dst_ok && (quoted_data_len == 0 || pr.data_len == 0)) rank = 4;
        else if (seq_ok && dst_ok) rank = 3;
        else if (seq_ok) rank = 2;
        else if (!has_quoted_hdr && pay_ok && dst_ok) rank = 2;
        else if (!has_quoted_hdr && (pay_ok || (dst_ok && (quoted_data_len == 0 || pr.data_len == 0)))) rank = 1;
        if (rank > best_rank || (rank == best_rank && rank > 0 && pr.order < best_order)) {
          best = static_cast<int>(i);
          best_rank = rank;
          best_order = pr.order;
        }
      }
      if (best < 0) {
        for (size_t i = 0; i < std::size(st.probes); ++i) {
          if (st.probes[i].active && !st.probes[i].is_v6 && st.probes[i].order < best_order) {
            best = static_cast<int>(i);
            best_order = st.probes[i].order;
          }
        }
      }
      if (best >= 0) {
        IcmpProbe& pr = st.probes[best];
        match_id = pr.guest_id;
        match_seq = pr.seq;
        if (!match_dst) match_dst = pr.dst_ip;
        match_ttl = pr.ttl ? pr.ttl : 1;
        match_icmp_len = pr.orig_icmp_len >= 8 ? pr.orig_icmp_len : 8;
        if (!peek) pr.active = false;
      }
    }
  }
  uint32_t local_ip = (ntohl(off_ip) >> 24) == 127 ? htonl(0x7f000001u) : net_ipv4_source();
  if (!local_ip) local_ip = htonl(0x7f000001u);
  uint8_t pkt[56] = {};
  write_ipv4_hdr(pkt, 56, 64, off_ip, local_ip);
  pkt[20] = ee_type;
  pkt[21] = ee_code;
  uint16_t inner_tot = static_cast<uint16_t>(std::min<uint32_t>(20u + match_icmp_len, 65535u));
  write_ipv4_hdr(pkt + 28, inner_tot, match_ttl, local_ip, match_dst ? match_dst : off_ip);
  pkt[48] = 8;  // original ICMP Echo Request
  pkt[49] = 0;
  memcpy(pkt + 52, &match_id, 2);
  memcpy(pkt + 54, &match_seq, 2);
  uint16_t inner_csum = rfc1071_checksum(pkt + 48, 8);
  memcpy(pkt + 50, &inner_csum, 2);
  uint16_t outer_csum = rfc1071_checksum(pkt + 20, 36);
  memcpy(pkt + 22, &outer_csum, 2);
  if (truncated_out && sizeof(pkt) > dst_cap) *truncated_out = true;
  size_t copy_n = std::min<size_t>(dst_cap, sizeof pkt);
  if (copy_n && dst_buf) memcpy(dst_buf, pkt, copy_n);
  return static_cast<ssize_t>(copy_n);
}

ssize_t icmp_recv_packet(int fd, uint8_t* dst_buf, size_t dst_cap, int flags,
                         sockaddr_storage* peer_out, socklen_t* peer_len_out,
                         bool* truncated_out = nullptr) {
  if (truncated_out) *truncated_out = false;
  const bool peek = (flags & MSG_PEEK) != 0;

  // Serve any ICMP error packet previously cached by MSG_PEEK before reading from the kernel,
  // since Linux ip_recv_error() dequeues MSG_ERRQUEUE entries even when MSG_PEEK is set.
  if (auto m = socket_meta(fd, false)) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    if (m->icmp && m->icmp->has_peeked_err) {
      IcmpState& st = *m->icmp;
      if (st.has_peeked_err_peer && peer_out && peer_len_out) {
        memset(peer_out, 0, sizeof *peer_out);
        memcpy(peer_out, &st.peeked_err_peer, sizeof st.peeked_err_peer);
        *peer_len_out = sizeof st.peeked_err_peer;
      }
      if (truncated_out && st.peeked_err_len > dst_cap) *truncated_out = true;
      size_t copy_n = std::min<size_t>(dst_cap, st.peeked_err_len);
      if (copy_n && dst_buf) memcpy(dst_buf, st.peeked_err_pkt, copy_n);
      if (!peek) st.has_peeked_err = false;
      return static_cast<ssize_t>(copy_n);
    }
  }

  std::vector<uint8_t> raw(65536);
  sockaddr_storage src_sa{};
  iovec iov{raw.data(), raw.size()};
  alignas(cmsghdr) uint8_t cbuf[128] = {};
  msghdr msg{};
  msg.msg_name = &src_sa;
  msg.msg_namelen = sizeof src_sa;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof cbuf;

  ssize_t r = recvmsg(fd, &msg, flags | MSG_TRUNC);
  int saved_err = r < 0 ? errno : 0;
  // When IP_RECVERR is enabled, an intermediate router's ICMP Time Exceeded sits in MSG_ERRQUEUE
  // and may also leave a pending socket error on normal recvmsg; check MSG_ERRQUEUE first.
  if (r < 0) {
    sockaddr_storage err_sa{};
    uint8_t err_payload[256];
    iovec eiov{err_payload, sizeof err_payload};
    alignas(cmsghdr) uint8_t ecbuf[256] = {};
    msghdr emsg{};
    emsg.msg_name = &err_sa;
    emsg.msg_namelen = sizeof err_sa;
    emsg.msg_iov = &eiov;
    emsg.msg_iovlen = 1;
    emsg.msg_control = ecbuf;
    emsg.msg_controllen = sizeof ecbuf;
    ssize_t er = recvmsg(fd, &emsg, MSG_ERRQUEUE | MSG_DONTWAIT);
    if (er >= 0) {
      uint32_t orig_dst_ip = 0;
      if (emsg.msg_namelen >= sizeof(sockaddr_in) && err_sa.ss_family == AF_INET) {
        orig_dst_ip = reinterpret_cast<const sockaddr_in&>(err_sa).sin_addr.s_addr;
      }
      for (cmsghdr* c = CMSG_FIRSTHDR(&emsg); c; c = CMSG_NXTHDR(&emsg, c)) {
        if (c->cmsg_level == SOL_IP && c->cmsg_type == IP_RECVERR &&
            c->cmsg_len >= CMSG_LEN(sizeof(sock_extended_err))) {
          const auto* ee = reinterpret_cast<const sock_extended_err*>(CMSG_DATA(c));
          if (ee->ee_origin == SO_EE_ORIGIN_ICMP) {
            const sockaddr* off = SO_EE_OFFENDER(ee);
            uint32_t off_ip = 0;
            sockaddr_in off_sin{};
            bool has_off_sin = false;
            if (off && off->sa_family == AF_INET) {
              const auto* sin = reinterpret_cast<const sockaddr_in*>(off);
              off_ip = sin->sin_addr.s_addr;
              off_sin = *sin;
              has_off_sin = true;
              if (peer_out && peer_len_out) {
                memset(peer_out, 0, sizeof *peer_out);
                memcpy(peer_out, sin, sizeof *sin);
                *peer_len_out = sizeof *sin;
              }
            }
            if (peek) {
              // Synthesize full packet once and cache it so the following non-peek receive sees it.
              uint8_t full_pkt[56]{};
              ssize_t full_n = synthesize_icmp_err_packet(
                  fd, ee->ee_type, ee->ee_code, off_ip, orig_dst_ip,
                  err_payload, static_cast<size_t>(er), false, full_pkt, sizeof full_pkt, nullptr);
              if (full_n > 0) {
                if (auto m = socket_meta(fd, false)) {
                  std::lock_guard<std::mutex> hold(g_meta_lock);
                  IcmpState& st = ensure_icmp_locked(*m);
                  memcpy(st.peeked_err_pkt, full_pkt, static_cast<size_t>(full_n));
                  st.peeked_err_len = static_cast<size_t>(full_n);
                  st.peeked_err_peer = off_sin;
                  st.has_peeked_err_peer = has_off_sin;
                  st.has_peeked_err = true;
                }
                if (truncated_out && static_cast<size_t>(full_n) > dst_cap) *truncated_out = true;
                size_t copy_n = std::min<size_t>(dst_cap, static_cast<size_t>(full_n));
                if (copy_n && dst_buf) memcpy(dst_buf, full_pkt, copy_n);
                return static_cast<ssize_t>(copy_n);
              }
              return full_n;
            }
            return synthesize_icmp_err_packet(fd, ee->ee_type, ee->ee_code, off_ip, orig_dst_ip,
                                              err_payload, static_cast<size_t>(er), false,
                                              dst_buf, dst_cap, truncated_out);
          }
        }
      }
    }
    if (saved_err == EHOSTUNREACH || saved_err == ENETUNREACH || saved_err == ETIMEDOUT ||
        saved_err == ECONNREFUSED || saved_err == EPROTO) {
      msg.msg_namelen = sizeof src_sa;
      msg.msg_controllen = sizeof cbuf;
      r = recvmsg(fd, &msg, flags | MSG_TRUNC);
      if (r < 0) saved_err = errno;
    }
    if (r < 0) {
      errno = saved_err;
      return -1;
    }
  }

  const size_t full_icmp_len = static_cast<size_t>(r);
  const size_t cap_icmp_len = std::min(full_icmp_len, raw.size());
  uint32_t src_ip = 0;
  if (src_sa.ss_family == AF_INET) {
    src_ip = reinterpret_cast<const sockaddr_in&>(src_sa).sin_addr.s_addr;
    if (peer_out && peer_len_out) {
      memcpy(peer_out, &src_sa, sizeof(sockaddr_in));
      *peer_len_out = sizeof(sockaddr_in);
    }
  }

  // Resolve the guest ICMP identifier after recvmsg returns so concurrent or pipelined requests
  // with distinct IDs each restore their own identifier.
  uint16_t guest_id = 0;
  if (auto m = socket_meta(fd, false)) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    if (m->icmp) {
      IcmpState& st = *m->icmp;
      guest_id = st.guest_id;
      if (cap_icmp_len >= 8 && raw[0] == 0 /*ICMP_ECHOREPLY*/) {
        uint16_t rseq = 0;
        memcpy(&rseq, raw.data() + 6, 2);
        int best = -1;
        int best_rank = 0;  // 2: seq + src_ip, 1: seq
        uint64_t best_order = UINT64_MAX;
        for (size_t i = 0; i < std::size(st.probes); ++i) {
          const IcmpProbe& pr = st.probes[i];
          if (!pr.active || pr.is_v6 || pr.seq != rseq) continue;
          int rank = (src_ip && pr.dst_ip == src_ip) ? 2 : 1;
          if (rank > best_rank || (rank == best_rank && pr.order < best_order)) {
            best = static_cast<int>(i);
            best_rank = rank;
            best_order = pr.order;
          }
        }
        if (best >= 0) {
          guest_id = st.probes[best].guest_id;
          if (!peek) st.probes[best].active = false;
        }
      }
    }
  }

  uint8_t ttl = 64;
  for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL && c->cmsg_len >= CMSG_LEN(sizeof(int))) {
      int t = 0;
      memcpy(&t, CMSG_DATA(c), sizeof t);
      if (t > 0 && t <= 255) ttl = static_cast<uint8_t>(t);
    }
  }
  if (cap_icmp_len >= 8) {
    memcpy(raw.data() + 4, &guest_id, 2);
    raw[2] = 0;
    raw[3] = 0;
    uint16_t csum = rfc1071_checksum(raw.data(), cap_icmp_len);
    memcpy(raw.data() + 2, &csum, 2);
  }
  uint32_t local_ip = (ntohl(src_ip) >> 24) == 127 ? htonl(0x7f000001u) : net_ipv4_source();
  if (!local_ip) local_ip = htonl(0x7f000001u);

  const size_t total = 20 + full_icmp_len;
  const uint16_t hdr_tot = static_cast<uint16_t>(std::min<size_t>(total, 65535u));
  uint8_t ip_hdr[20];
  write_ipv4_hdr(ip_hdr, hdr_tot, ttl, src_ip, local_ip);
  if (truncated_out && ((msg.msg_flags & MSG_TRUNC) || total > dst_cap)) *truncated_out = true;
  const size_t copy_h = std::min<size_t>(dst_cap, 20);
  if (copy_h && dst_buf) memcpy(dst_buf, ip_hdr, copy_h);
  if (dst_cap > 20 && dst_buf) {
    const size_t copy_b = std::min<size_t>(dst_cap - 20, cap_icmp_len);
    memcpy(dst_buf + 20, raw.data(), copy_b);
  }
  return static_cast<ssize_t>(std::min<size_t>(dst_cap, 20 + cap_icmp_len));
}

// Android 10 and later deny ordinary app UIDs access to /proc/net.
// Keep the route-table fallback for shell, root and standalone Linux.
bool proc_routes_allowed() {
#ifdef __ANDROID__
  static const int api = android_get_device_api_level();
  const uid_t app_id = getuid() % 100000;  // Android's per-user UID range
  if (api >= 29 && app_id >= 10000 && app_id <= 19999) return false;
#endif
  return true;
}

// Resolve the active non-loopback host interface backing guest en0 (index 4).
// Prefers non-point-to-point broadcast/multicast interfaces (wlan0/eth0) so link-local IPv6
// and multicast traffic on en0 are not misrouted to a point-to-point TUN overlay.
uint32_t default_host_ifindex() {
  uint32_t best = 0, fallback_p2p = 0;
  const auto link = wifi::carplay_link();
  const uint32_t src4 = link ? link.local : net_ipv4_source();
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) == 0 && list) {
    auto is_p2p_name = [&](const char* name) {
      for (ifaddrs* it = list; it; it = it->ifa_next) {
        if (it->ifa_name && !strcmp(it->ifa_name, name))
          return (it->ifa_flags & IFF_POINTOPOINT) != 0;
      }
      return false;
    };
    if (src4 != 0) {
      for (ifaddrs* it = list; it; it = it->ifa_next) {
        if (!it->ifa_name || !it->ifa_addr || !(it->ifa_flags & IFF_UP) ||
            (it->ifa_flags & IFF_LOOPBACK))
          continue;
        if (it->ifa_addr->sa_family == AF_INET &&
            reinterpret_cast<sockaddr_in*>(it->ifa_addr)->sin_addr.s_addr == src4) {
          uint32_t idx = if_nametoindex(it->ifa_name);
          if (idx > 1) {
            if (it->ifa_flags & IFF_POINTOPOINT) { if (!fallback_p2p) fallback_p2p = idx; }
            else { best = idx; break; }
          }
        }
      }
    }
    if (link) {
      freeifaddrs(list);
      return best;  // never substitute an unrelated interface for the hotspot
    }
    const bool probe_routes = best <= 1 && proc_routes_allowed();
    if (probe_routes) {
      if (FILE* rf = fopen("/proc/net/route", "r")) {
        char line[256];
        (void)fgets(line, sizeof line, rf);
        while (fgets(line, sizeof line, rf)) {
          char ifname[32] = {};
          unsigned dest = 1, rflags = 0;
          if (sscanf(line, "%31s %x %*x %x", ifname, &dest, &rflags) == 3 &&
              dest == 0 && (rflags & 1u) && strcmp(ifname, "lo") != 0) {
            uint32_t idx = if_nametoindex(ifname);
            if (idx > 1) {
              if (is_p2p_name(ifname)) { if (!fallback_p2p) fallback_p2p = idx; }
              else { best = idx; break; }
            }
          }
        }
        fclose(rf);
      }
    }
    if (probe_routes && best <= 1) {
      if (FILE* rf6 = fopen("/proc/net/ipv6_route", "r")) {
        char line[256];
        while (fgets(line, sizeof line, rf6)) {
          char dst6[40] = {}, pfx[8] = {}, dev[32] = {};
          unsigned rflags = 0;
          if (sscanf(line, "%39s %7s %*s %*s %*s %*s %*s %*s %x %31s", dst6, pfx, &rflags, dev) == 4 &&
              !strcmp(dst6, "00000000000000000000000000000000") && !strcmp(pfx, "00") &&
              (rflags & 1u) && strcmp(dev, "lo") != 0) {
            uint32_t idx = if_nametoindex(dev);
            if (idx > 1) {
              if (is_p2p_name(dev)) { if (!fallback_p2p) fallback_p2p = idx; }
              else { best = idx; break; }
            }
          }
        }
        fclose(rf6);
      }
    }
    if (best <= 1) {
      for (ifaddrs* it = list; it; it = it->ifa_next) {
        if (!it->ifa_name || !it->ifa_addr || !(it->ifa_flags & IFF_UP) ||
            (it->ifa_flags & IFF_LOOPBACK))
          continue;
        int fam = it->ifa_addr->sa_family;
        if (fam == AF_INET6 || fam == AF_INET) {
          uint32_t idx = if_nametoindex(it->ifa_name);
          if (idx > 1) {
            if (it->ifa_flags & IFF_POINTOPOINT) { if (!fallback_p2p) fallback_p2p = idx; }
            else { best = idx; break; }
          }
        }
      }
    }
    freeifaddrs(list);
  }
  if (best > 1) return best;
  return fallback_p2p > 1 ? fallback_p2p : 0;
}

// Bijection swapping guest en0 (4) and the active host interface so en0 resolves to a real
// host interface while secondary host interfaces preserve distinct indices across round trips.
uint32_t guest_ifindex_to_host(uint32_t gif) {
  if (gif == 0 || gif == 1) return gif;
  const uint32_t h_en0 = default_host_ifindex();
  if (gif == kInterfaceIndex) return h_en0;
  if (h_en0 > 1 && gif == h_en0) return kInterfaceIndex;
  return gif;
}

uint32_t host_ifindex_to_guest(uint32_t hif) {
  if (hif == 0 || hif == 1) return hif;
  const uint32_t h_en0 = default_host_ifindex();
  if (h_en0 > 1) {
    if (hif == h_en0) return kInterfaceIndex;
    if (hif == kInterfaceIndex) return h_en0;
  }
  return hif;
}

// A connected datagram socket addressed to itself carries PF_ROUTE acknowledgements.
// Linux allocates its unique local address (autobind). Its queue and address therefore
// follow the socket through dup and fork without another descriptor to close or inherit.
std::atomic<bool> g_has_routes{false};

Sys open_route_socket(int type) {
  if (type != SOCK_RAW) return Sys::fail(d::err(EPROTOTYPE));
  int fd = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (fd < 0) return host(fd);
  sockaddr_un name{};
  name.sun_family = AF_UNIX;
  sockaddr* addr = reinterpret_cast<sockaddr*>(&name);
  socklen_t len = sizeof name;
  if (bind(fd, addr, offsetof(sockaddr_un, sun_path)) || getsockname(fd, addr, &len) || connect(fd, addr, len)) {
    int e = errno;
    close(fd);
    return Sys::fail(d::err(e));
  }
  set_local_dgram(fd, true);
  meta_install_fresh(fd, false);
  g_has_routes = true;
  return Sys::ok(fd);
}

struct NstatWatch {
  uint32_t provider = 0;
  uint64_t filter = 0;
  int32_t target_pid = 0;
};

struct CtlSocket {
  int fd = -1;
  int peer = -1;
  uint32_t ctl_id = 0;
  std::vector<NstatWatch> watches;
  std::vector<uint64_t> announced;
  std::vector<uint64_t> removed;
};

std::mutex g_ctl_lock;
std::vector<CtlSocket> g_ctl_sockets;
std::atomic<bool> g_has_nstat{false};

void set_inert_ctl(int fd, bool v) {
  if (fd < 0 || fd >= kInertBits) return;
  uint64_t bit = 1ull << (fd & 63);
  if (v) g_inert_ctl[fd >> 6].fetch_or(bit, std::memory_order_relaxed);
  else g_inert_ctl[fd >> 6].fetch_and(~bit, std::memory_order_relaxed);
}

bool is_inert_ctl(int fd) {
  return fd >= 0 && fd < kInertBits &&
         (g_inert_ctl[fd >> 6].load(std::memory_order_relaxed) & (1ull << (fd & 63))) != 0;
}

void ctl_register(int fd, int peer) {
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (auto& s : g_ctl_sockets) {
    if (s.fd == fd) {
      if (s.peer >= 0 && s.peer != peer) close(s.peer);
      s = CtlSocket{fd, peer, 0, {}, {}, {}};
      return;
    }
  }
  g_ctl_sockets.push_back(CtlSocket{fd, peer, 0, {}, {}, {}});
}

void ctl_connect(int fd, uint32_t ctl_id) {
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (auto& s : g_ctl_sockets) {
    if (s.fd == fd) {
      s.ctl_id = ctl_id;
      if (ctl_id == kNstatCtlId) {
        int buf = 512 * 1024;
        setsockopt(s.fd, SOL_SOCKET, SO_RCVBUF, &buf, sizeof buf);
        setsockopt(s.peer, SOL_SOCKET, SO_SNDBUF, &buf, sizeof buf);
        g_has_nstat.store(true, std::memory_order_release);
      }
      return;
    }
  }
}

void ctl_close(int fd) {
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (size_t i = 0; i < g_ctl_sockets.size(); ++i) {
    if (g_ctl_sockets[i].fd == fd) {
      if (g_ctl_sockets[i].peer >= 0) close(g_ctl_sockets[i].peer);
      g_ctl_sockets.erase(g_ctl_sockets.begin() + i);
      break;
    }
  }
  bool any = false;
  for (const auto& s : g_ctl_sockets)
    if (s.ctl_id == kNstatCtlId) { any = true; break; }
  g_has_nstat.store(any, std::memory_order_release);
}

// Darwin ntstat wire protocol layouts and message identifiers, from XNU bsd/net/ntstat.h.
// TcpDesc::tail_pad[32] is locally inferred padding to cover fields added to
// nstat_tcp_descriptor in macOS 27 (xnu-13432) so NetworkStatistics.framework accepts the record.
namespace ntstat {

struct Hdr {
  uint64_t context;
  uint32_t type;
  uint16_t length;
  uint16_t flags;
};
static_assert(sizeof(Hdr) == 16);

struct Counts {
  uint64_t rxpackets, rxbytes, txpackets, txbytes;
  uint64_t cell_rxbytes, cell_txbytes, wifi_rxbytes, wifi_txbytes, wired_rxbytes, wired_txbytes;
  uint32_t rxdup, rxooo, txretrans, conn_att, conn_succ, min_rtt, avg_rtt, var_rtt;
};
static_assert(sizeof(Counts) == 112);

struct ActivityBitmap {
  uint64_t start;
  uint64_t bitmap[2];
};
static_assert(sizeof(ActivityBitmap) == 24);

struct TrafficStats {
  uint64_t rxpackets, rxbytes, txpackets, txbytes;
  ActivityBitmap bitmap;
};
static_assert(sizeof(TrafficStats) == 56);

struct DetailedCounts {
  TrafficStats media[7];  // total, cell, wifi_infra, wifi_non_infra, wired, bt, alt
  uint64_t rxdup, rxooo, txretrans;
  uint32_t min_rtt, avg_rtt, var_rtt, xtra_flags;
  uint8_t xtra_uuid[16];
};
static_assert(sizeof(DetailedCounts) == 448);

struct TcpDesc {
  uint64_t upid, eupid, start_timestamp, timestamp, rx_transfer_size, tx_transfer_size;
  ActivityBitmap activity_bitmap;
  uint32_t ifindex, state;
  uint32_t sndbufsize, sndbufused, rcvbufsize, rcvbufused;
  uint32_t txunacked, txwindow, txcwindow, traffic_class, traffic_mgt_flags;
  uint32_t pid, epid;
  uint8_t local[28];
  uint8_t remote[28];
  char cc_algo[16];
  char pname[64];
  uint8_t uuid[16], euuid[16], vuuid[16], fuuid[16];
  uint32_t persona_id, uid, connstatus, ifnet_properties;
  uint8_t fallback_mode, reserved[3];
  uint8_t tail_pad[32];  // accommodate newer Darwin nstat_tcp_descriptor trailing fields
};
static_assert(sizeof(TcpDesc) == 376);

struct UdpDesc {
  uint64_t upid, eupid, start_timestamp, timestamp;
  ActivityBitmap activity_bitmap;
  uint8_t local[28];
  uint8_t remote[28];
  uint32_t ifindex;
  uint32_t rcvbufsize, rcvbufused, traffic_class;
  uint32_t pid;
  char pname[64];
  uint32_t epid;
  uint8_t uuid[16], euuid[16], vuuid[16], fuuid[16];
  uint32_t persona_id, uid, ifnet_properties;
  uint8_t fallback_mode, reserved[3];
};
static_assert(sizeof(UdpDesc) == 280);

struct MsgAdded {
  Hdr hdr;
  uint64_t srcref;
  uint32_t provider;
  uint8_t reserved[4];
};
static_assert(sizeof(MsgAdded) == 32);

struct MsgRemoved {
  Hdr hdr;
  uint64_t srcref;
};
static_assert(sizeof(MsgRemoved) == 24);

struct MsgCounts {
  Hdr hdr;
  uint64_t srcref;
  uint64_t event_flags;
  Counts counts;
};
static_assert(sizeof(MsgCounts) == 144);

struct MsgDescHdr {
  Hdr hdr;
  uint64_t srcref;
  uint64_t event_flags;
  uint32_t provider;
  uint8_t reserved[4];
};
static_assert(sizeof(MsgDescHdr) == 40);

struct MsgUpdateHdr {
  Hdr hdr;
  uint64_t srcref;
  uint64_t event_flags;
  Counts counts;
  uint32_t provider;
  uint8_t reserved[4];
};
static_assert(sizeof(MsgUpdateHdr) == 152);

struct MsgDetailsHdr {
  Hdr hdr;
  uint64_t srcref;
  uint64_t event_flags;
  DetailedCounts counts;
  uint32_t provider;
  uint8_t reserved[4];
};
static_assert(sizeof(MsgDetailsHdr) == 488);

constexpr uint32_t kWifiNonLocal = 0x00000008u | 0x00001000u | 0x00010000u;  // WIFI | NON_LOCAL | WIFI_INFRA
constexpr uint64_t kSrcRefAll = ~0ull;

uint64_t make_srcref(uint32_t provider, int32_t pid) {
  return (static_cast<uint64_t>(provider) << 32) | static_cast<uint32_t>(pid);
}

void send_pkt(int peer, const void* data, size_t len) {
  if (peer >= 0 && len > 0) send(peer, data, len, MSG_DONTWAIT | MSG_NOSIGNAL);
}

void send_success(int peer, uint64_t ctx) {
  Hdr h{ctx, 0 /*NSTAT_MSG_TYPE_SUCCESS*/, sizeof(Hdr), 0};
  send_pkt(peer, &h, sizeof h);
}

void fill_counts(Counts& c, uint64_t rxb, uint64_t txb, uint64_t rxp, uint64_t txp) {
  c = {};
  c.rxpackets = rxp;
  c.rxbytes = rxb;
  c.txpackets = txp;
  c.txbytes = txb;
  c.wifi_rxbytes = rxb;
  c.wifi_txbytes = txb;
}

void fill_detailed(DetailedCounts& d, uint64_t rxb, uint64_t txb, uint64_t rxp, uint64_t txp) {
  d = {};
  auto set = [&](TrafficStats& ts) {
    ts.rxpackets = rxp;
    ts.rxbytes = rxb;
    ts.txpackets = txp;
    ts.txbytes = txb;
  };
  set(d.media[0]);  // ms_total
  set(d.media[2]);  // ms_wifi_infra
}

void fill_sockaddr_in(uint8_t (&dst)[28], uint32_t ip_be, uint16_t port_be) {
  memset(dst, 0, sizeof dst);
  dst[0] = 16;
  dst[1] = 2;  // AF_INET
  memcpy(dst + 2, &port_be, 2);
  memcpy(dst + 4, &ip_be, 4);
}

void fill_tcp_desc(TcpDesc& d, const proc::NetSnapshot& s) {
  d = {};
  uint64_t now = commpage::absolute_time();
  d.upid = static_cast<uint64_t>(s.pid);
  d.eupid = d.upid;
  d.start_timestamp = proc::start_abstime_of(s.pid);
  d.timestamp = now;
  d.ifindex = kInterfaceIndex;
  d.state = 0;  // unspecified aggregate state
  d.pid = static_cast<uint32_t>(s.pid);
  d.epid = d.pid;
  // Per-process aggregates have no single endpoint; report unspecified AF_INET addresses.
  fill_sockaddr_in(d.local, 0, 0);
  fill_sockaddr_in(d.remote, 0, 0);
  snprintf(d.pname, sizeof d.pname, "%s", s.comm);
  d.uid = s.uid;
  d.ifnet_properties = kWifiNonLocal;
}

void fill_udp_desc(UdpDesc& d, const proc::NetSnapshot& s) {
  d = {};
  uint64_t now = commpage::absolute_time();
  d.upid = static_cast<uint64_t>(s.pid);
  d.eupid = d.upid;
  d.start_timestamp = proc::start_abstime_of(s.pid);
  d.timestamp = now;
  fill_sockaddr_in(d.local, 0, 0);
  fill_sockaddr_in(d.remote, 0, 0);
  d.ifindex = kInterfaceIndex;
  d.pid = static_cast<uint32_t>(s.pid);
  snprintf(d.pname, sizeof d.pname, "%s", s.comm);
  d.epid = d.pid;
  d.uid = s.uid;
  d.ifnet_properties = kWifiNonLocal;
}

bool is_announced(const CtlSocket& s, uint64_t ref) {
  return std::find(s.announced.begin(), s.announced.end(), ref) != s.announced.end();
}

bool is_removed(const CtlSocket& s, uint64_t ref) {
  return std::find(s.removed.begin(), s.removed.end(), ref) != s.removed.end();
}

void ensure_announced(CtlSocket& s, uint32_t provider, uint64_t filter, uint64_t ref) {
  if (is_announced(s, ref)) return;
  s.announced.push_back(ref);
  if (filter & 0x0000000000100000ull /*NSTAT_FILTER_SUPPRESS_SRC_ADDED*/) return;
  MsgAdded msg{};
  msg.hdr = {0, 10001 /*NSTAT_MSG_TYPE_SRC_ADDED*/, sizeof msg, 0};
  msg.srcref = ref;
  msg.provider = provider;
  send_pkt(s.peer, &msg, sizeof msg);
}

void emit_source(int peer, uint32_t reply_type, uint64_t ctx, uint32_t provider,
                 const proc::NetSnapshot& sn) {
  bool tcp = (provider == 2);
  uint64_t rxb = tcp ? sn.tcp_rx_bytes : sn.udp_rx_bytes;
  uint64_t txb = tcp ? sn.tcp_tx_bytes : sn.udp_tx_bytes;
  uint64_t rxp = tcp ? sn.tcp_rx_packets : sn.udp_rx_packets;
  uint64_t txp = tcp ? sn.tcp_tx_packets : sn.udp_tx_packets;
  uint64_t ref = make_srcref(provider, sn.pid);

  if (reply_type == 10004 /*SRC_COUNTS*/) {
    MsgCounts msg{};
    msg.hdr = {ctx, 10004, sizeof msg, 0};
    msg.srcref = ref;
    fill_counts(msg.counts, rxb, txb, rxp, txp);
    send_pkt(peer, &msg, sizeof msg);
    return;
  }
  uint8_t buf[sizeof(MsgDetailsHdr) + sizeof(TcpDesc)] = {};
  size_t hsz = 0;
  if (reply_type == 10003 /*SRC_DESC*/) {
    MsgDescHdr h{};
    h.srcref = ref;
    h.provider = provider;
    hsz = sizeof h;
    memcpy(buf, &h, hsz);
  } else if (reply_type == 10006 /*SRC_UPDATE*/) {
    MsgUpdateHdr h{};
    h.srcref = ref;
    h.provider = provider;
    fill_counts(h.counts, rxb, txb, rxp, txp);
    hsz = sizeof h;
    memcpy(buf, &h, hsz);
  } else if (reply_type == 10008 /*SRC_DETAILS*/) {
    MsgDetailsHdr h{};
    h.srcref = ref;
    h.provider = provider;
    fill_detailed(h.counts, rxb, txb, rxp, txp);
    hsz = sizeof h;
    memcpy(buf, &h, hsz);
  } else {
    return;
  }
  size_t dsz = tcp ? sizeof(TcpDesc) : sizeof(UdpDesc);
  if (tcp) {
    TcpDesc td{};
    fill_tcp_desc(td, sn);
    memcpy(buf + hsz, &td, dsz);
  } else {
    UdpDesc ud{};
    fill_udp_desc(ud, sn);
    memcpy(buf + hsz, &ud, dsz);
  }
  Hdr hdr{ctx, reply_type, static_cast<uint16_t>(hsz + dsz), 0};
  memcpy(buf, &hdr, sizeof hdr);
  send_pkt(peer, buf, hsz + dsz);
}

void handle_message(CtlSocket& s, const uint8_t* data, size_t len) {
  if (len < sizeof(Hdr)) return;
  Hdr hdr{};
  memcpy(&hdr, data, sizeof hdr);
  const bool self_only = identity::ios() && proc::cred().euid != 0;
  const int32_t self_pid = proc::self_pid();

  auto snapshot_all = [&]() {
    std::vector<proc::NetSnapshot> snaps(proc::kMaxProcs);
    int n = proc::snapshot_net(snaps.data(), proc::kMaxProcs);
    snaps.resize(n);
    return snaps;
  };

  auto matches = [&](const NstatWatch& w, const proc::NetSnapshot& sn) {
    if (self_only && sn.pid != self_pid) return false;
    if (w.target_pid > 0 && sn.pid != w.target_pid) return false;
    if (is_removed(s, make_srcref(w.provider, sn.pid))) return false;
    if (w.provider == 2) return (sn.tcp_rx_bytes | sn.tcp_tx_bytes) != 0;
    if (w.provider == 4) return (sn.udp_rx_bytes | sn.udp_tx_bytes) != 0;
    return false;
  };

  switch (hdr.type) {
    case 1002: {  // NSTAT_MSG_TYPE_ADD_ALL_SRCS
      if (len < 36) break;
      uint64_t filter = 0;
      uint32_t provider = 0;
      int32_t target_pid = 0;
      memcpy(&filter, data + 16, 8);
      memcpy(&provider, data + 32, 4);
      if (len >= 40) memcpy(&target_pid, data + 36, 4);
      if (provider == 2 || provider == 4) {
        std::erase_if(s.removed, [provider](uint64_t ref) { return (ref >> 32) == provider; });
        bool dup = false;
        for (auto& w : s.watches) {
          if (w.provider == provider) {
            w.filter = filter;
            w.target_pid = target_pid;
            dup = true;
            break;
          }
        }
        if (!dup) s.watches.push_back(NstatWatch{provider, filter, target_pid});
        auto snaps = snapshot_all();
        for (const auto& sn : snaps) {
          if (!matches(NstatWatch{provider, filter, target_pid}, sn)) continue;
          uint64_t ref = make_srcref(provider, sn.pid);
          ensure_announced(s, provider, filter, ref);
        }
      }
      if (hdr.context) send_success(s.peer, hdr.context);
      break;
    }
    case 1003: {  // NSTAT_MSG_TYPE_REM_SRC
      if (len >= 24) {
        uint64_t ref = 0;
        memcpy(&ref, data + 16, 8);
        std::erase(s.announced, ref);
        if (!is_removed(s, ref)) s.removed.push_back(ref);
        MsgRemoved rem{{0, 10002, sizeof rem, 0}, ref};
        send_pkt(s.peer, &rem, sizeof rem);
      }
      if (hdr.context) send_success(s.peer, hdr.context);
      break;
    }
    case 1004:  // NSTAT_MSG_TYPE_QUERY_SRC
    case 1005:  // NSTAT_MSG_TYPE_GET_SRC_DESC
    case 1007:  // NSTAT_MSG_TYPE_GET_UPDATE
    case 1009: {  // NSTAT_MSG_TYPE_GET_DETAILS
      if (len < 24) break;
      uint64_t srcref = 0;
      memcpy(&srcref, data + 16, 8);
      uint32_t rtype = hdr.type == 1004 ? 10004 : hdr.type == 1005 ? 10003 : hdr.type == 1007 ? 10006 : 10008;
      auto snaps = snapshot_all();
      if (srcref == kSrcRefAll) {
        for (const auto& w : s.watches) {
          for (const auto& sn : snaps) {
            if (!matches(w, sn)) continue;
            uint64_t ref = make_srcref(w.provider, sn.pid);
            ensure_announced(s, w.provider, w.filter, ref);
            emit_source(s.peer, rtype, 0, w.provider, sn);
          }
        }
        if (hdr.context) send_success(s.peer, hdr.context);
      } else {
        uint32_t prov = static_cast<uint32_t>(srcref >> 32);
        int32_t pid = static_cast<int32_t>(srcref & 0xffffffffu);
        bool sent_one = false;
        if ((!self_only || pid == self_pid) && !is_removed(s, srcref)) {
          for (const auto& sn : snaps) {
            if (sn.pid == pid && (prov == 2 || prov == 4)) {
              emit_source(s.peer, rtype, hdr.context, prov, sn);
              sent_one = true;
              break;
            }
          }
        }
        if (!sent_one && hdr.context) send_success(s.peer, hdr.context);
      }
      break;
    }
    case 1008: {  // NSTAT_MSG_TYPE_SUBSCRIBE_SYSINFO
      if (hdr.context) send_success(s.peer, hdr.context);
      break;
    }
    default:
      if (hdr.context) send_success(s.peer, hdr.context);
      break;
  }
}

}  // namespace ntstat
}  // namespace

// Fast-path check for known socket descriptors without per-packet getsockopt();
// unknown descriptors (e.g. fileport::copy(), post-dup, or post-fork) fall back to probing.
bool local_dgram(int fd) {
  if (fd < 0) return false;
  if (fd < kInertBits) {
    const unsigned shift = static_cast<unsigned>(fd & 31) * 2;
    const uint64_t state = (g_local_dgram_state[fd >> 5].load(std::memory_order_acquire) >> shift) & 3ull;
    if (state == kLocalDgramUnix) return true;
    if (state == kLocalDgramOther) return false;
  }
  return local_dgram_probe(fd);
}

// Local datagram sockets. Darwin puts a datagram straight into its receiver's buffer: where
// that is full, the send fails at once with ENOBUFS, blocking socket or not (the datagram is
// dropped); Linux's blocks. launchd logs into the syslog socket it holds for logd before
// logd runs: on Linux it would wait there for ever. Known sockets use the atomic 2-bit
// classification cache above; unknown or invalidated descriptors fall back to probing the
// socket itself so duplicated, passed, or inherited descriptors still behave identically.

namespace {

// A send's result: a full local datagram receiver is ENOBUFS (local_dgram()).
Sys sent(bool dgram, long r) {
  if (r < 0 && errno == EAGAIN && dgram) return Sys::fail(d::err(ENOBUFS));
  return host(r);
}

// Linux tcp_sendmsg returns EPIPE (and raises SIGPIPE without MSG_NOSIGNAL) on a
// never-connected or listening TCP socket, whereas XNU sosendcheck returns ENOTCONN
// with no SIGPIPE. Distinguish never-connected / listening TCP sockets from broken
// established or connect-refused TCP sockets (which also transition to TCP_CLOSE).
bool tcp_never_connected(int fd) {
  int domain = 0;
  socklen_t len = sizeof domain;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) != 0 ||
      (domain != AF_INET && domain != AF_INET6))
    return false;
  int type = 0;
  len = sizeof type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) != 0 || type != SOCK_STREAM)
    return false;
  tcp_info ti{};
  len = sizeof ti;
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &len) != 0 ||
      static_cast<size_t>(len) < offsetof(tcp_info, tcpi_state) + sizeof(ti.tcpi_state))
    return false;
  constexpr uint8_t kLinuxTcpClose = 7;
  constexpr uint8_t kLinuxTcpListen = 10;
  if (ti.tcpi_state == kLinuxTcpListen) return true;
  if (ti.tcpi_state != kLinuxTcpClose) return false;
  if (auto meta = socket_meta(fd, false);
      meta && meta->connect_attempted.load(std::memory_order_acquire))
    return false;
  bool saw_segments = false;
  auto check_segs = [&]<typename T>(const T& tcp) {
    if constexpr (requires { tcp.tcpi_segs_out; tcp.tcpi_segs_in; }) {
      const size_t need = std::max(offsetof(T, tcpi_segs_out) + sizeof(tcp.tcpi_segs_out),
                                   offsetof(T, tcpi_segs_in) + sizeof(tcp.tcpi_segs_in));
      if (static_cast<size_t>(len) >= need && (tcp.tcpi_segs_out > 0 || tcp.tcpi_segs_in > 0))
        saw_segments = true;
    }
  };
  check_segs(ti);
  return !saw_segments;
}

bool check_tcp_unconnected(int fd) {
  if (!is_tcp_unconnected_bit(fd)) return false;
  if (tcp_never_connected(fd)) return true;
  set_tcp_unconnected(fd, false);
  return false;
}

struct SocketSendMode {
  int host_flags = 0;
  bool suppress_sigpipe = false;
  bool may_block = false;
  bool tcp_never_connected = false;
};

// Centralize host send flags, SIGPIPE suppression, and never-connected TCP
// classification across sendto, sendmsg, and net_dgram_write. Capture all
// fd-derived state BEFORE entering the host send so a concurrent close/dup2 on
// the descriptor during a blocking send cannot alter SIGPIPE suppression or
// ENOTCONN classification on return. Always pass MSG_NOSIGNAL to the host
// syscall so finish_socket_epipe() can uniformly map never-connected TCP
// EPIPE -> ENOTCONN without SIGPIPE and deliver SIGPIPE on unsuppressed EPIPE
// (including AF_UNIX SOCK_DGRAM after shutdown(SHUT_WR), where Linux
// unix_dgram_sendmsg returns EPIPE without generating SIGPIPE).
SocketSendMode prepare_socket_send(int fd, int darwin_host_flags, bool dgram) {
  const bool inert = is_inert_ctl(fd);
  const int host_flags =
      darwin_host_flags | MSG_NOSIGNAL | ((inert || dgram) ? MSG_DONTWAIT : 0);
  const int fl = inert ? -1 : fcntl(fd, F_GETFL);
  const bool suppress_sigpipe =
      inert || (darwin_host_flags & MSG_NOSIGNAL) != 0 || (fl >= 0 && (fl & O_NOATIME) != 0);
  const bool may_block =
      !(host_flags & MSG_DONTWAIT) && (fl >= 0 ? !(fl & O_NONBLOCK) : threads::fd_may_block(fd));
  const bool unconnected_tcp = !inert && !dgram && check_tcp_unconnected(fd);
  return {host_flags, suppress_sigpipe, may_block, unconnected_tcp};
}

void raise_thread_sigpipe() {
  const int saved = errno;
  syscall(SYS_tgkill, syscall(SYS_getpid), syscall(SYS_gettid), SIGPIPE);
  errno = saved;
}

void finish_socket_epipe(const SocketSendMode& send_mode, long r) {
  if (r >= 0 || errno != EPIPE) return;
  if (send_mode.tcp_never_connected) {
    errno = ENOTCONN;
    return;
  }
  if (!send_mode.suppress_sigpipe) raise_thread_sigpipe();
  errno = EPIPE;
}

bool fill_random(uint8_t* dst, size_t n) {
  uint8_t tmp[16];
  if (n > sizeof tmp) return false;
  size_t got = 0;
  while (got < n) {
    ssize_t r = getrandom(tmp + got, n - got, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    got += static_cast<size_t>(r);
  }
  memcpy(dst, tmp, n);
  return true;
}

// Darwin's sockaddr_un: length and family bytes, then a path of up to 104 bytes.
constexpr uint32_t kDarwinUnixPath = 104;
constexpr uint32_t kDarwinUnixSize = 2 + kDarwinUnixPath;
// The largest address a guest buffer receives (sockaddr_un; sockaddr_in6 is 28 bytes).
constexpr uint32_t kAddressMax = kDarwinUnixSize;

// Privileged loopback datagram ports. An iPhone's 127.0.0.1 is reachable from the device
// alone, and its root may bind any port. Android's loopback is shared by every app on the
// phone, and an app may not bind a port below 1024 (ip_unprivileged_port_start). So a guest
// UDP socket bound to 127.0.0.1 at a port below 1024 is a local datagram socket named
// <shm dir>/udp<port>, which no other app can reach (the app's data directory is its own) and
// which is this boot's alone (path::shm_dir, which a boot empties and --scratch moves). A UDP
// socket that sends or connects to such a port becomes one too, whether or not the port has
// a server yet, with a name of its own for the answers; a datagram for a port that has no
// server is dropped, as UDP's. Every address given back to the guest for these reads
// 127.0.0.1:<port>. Other loopback addresses and ports stay the host's. (A resolver at
// 127.0.0.1:53 for mDNSResponder, #210.)
constexpr char kLoPrefix[] = "/udp";
constexpr uint32_t kLoPrivileged = 1024;
constexpr uint32_t kLoopback = 0x7f000001;

// Where the parent would leave too little room even for one of the reply ports, use
// its directory descriptor (as read_local does). The /./ distinguishes the returned
// address from a guest Unix socket. No descriptor number needs to agree across processes.
struct LoDir {
  int fd = -1;
  ~LoDir() { if (fd >= 0) close(fd); }
};

bool lo_name(uint32_t port, sockaddr_un* un, socklen_t* len, LoDir& dir) {
  un->sun_family = AF_UNIX;
  int n;
  if (strlen(path::shm_dir()) + sizeof kLoPrefix + 5 <= sizeof un->sun_path) {
    n = snprintf(un->sun_path, sizeof un->sun_path, "%s%s%u", path::shm_dir(), kLoPrefix, port);
  } else {
    if (dir.fd < 0) dir.fd = open(path::shm_dir(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dir.fd < 0) return false;
    n = snprintf(un->sun_path, sizeof un->sun_path, "/proc/self/fd/%d/.%s%u", dir.fd, kLoPrefix, port);
  }
  if (n < 0 || static_cast<size_t>(n) >= sizeof un->sun_path) { errno = ENAMETOOLONG; return false; }
  *len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + n + 1);
  return true;
}

// The port a host local socket name stands for, or -1 where it is not one of these.
int lo_port(const char* name, size_t room) {
  std::string_view p(name, strnlen(name, room));
  std::string_view dir(path::shm_dir()), prefix(kLoPrefix);
  if (p.starts_with(dir)) {
    p.remove_prefix(dir.size());
  } else {
    constexpr std::string_view fds = "/proc/self/fd/";
    if (!p.starts_with(fds)) return -1;
    p.remove_prefix(fds.size());
    size_t digits = p.find_first_not_of("0123456789");
    if (!digits || digits == p.npos || p.substr(digits, 2) != "/.") return -1;
    p.remove_prefix(digits + 2);
  }
  if (!p.starts_with(prefix) || p.size() == prefix.size()) return -1;
  p.remove_prefix(prefix.size());
  uint32_t port = 0;
  for (char c : p) {
    if (c < '0' || c > '9' || (port = port * 10 + (c - '0')) > 65535) return -1;
  }
  return static_cast<int>(port);
}

// The port of a socket made into one of these, or -1.
int lo_bound_port(int fd) {
  sockaddr_un un{};
  socklen_t len = sizeof un;
  if (getsockname(fd, reinterpret_cast<sockaddr*>(&un), &len) != 0 || un.sun_family != AF_UNIX) return -1;
  return lo_port(un.sun_path, len > offsetof(sockaddr_un, sun_path) ? len - offsetof(sockaddr_un, sun_path) : 0);
}

bool inet_udp(int fd) {
  int v = 0;
  socklen_t n = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &v, &n) != 0 || v != AF_INET) return false;
  n = sizeof v;
  return getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &n) == 0 && v == SOCK_DGRAM;
}

// A stale probe describes the name only until the next bind. Keep the probe
// and unlink together with respect to binders and other closers across fork.
shm::Lock& lo_lock() {
  return *static_cast<shm::Lock*>(proc::shared_slot("loopback", sizeof(shm::Lock)));
}

// A name left by a socket that is gone: nothing answers a connect to it.
bool lo_stale(const sockaddr_un& un, socklen_t len) {
  int probe = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  bool stale = probe >= 0 && connect(probe, reinterpret_cast<const sockaddr*>(&un), len) != 0 &&
               errno == ECONNREFUSED;
  if (probe >= 0) close(probe);
  return stale;
}

// A private port has one bound socket, even across dup. Linux forgets a connected
// Unix datagram peer when it closes. Keep the destination by local port for the
// next send (inherited on fork, with no lock to inherit from another thread).
std::atomic<uint16_t> g_lo_peers[65536]{};
std::atomic<bool> g_has_loopback{false};

// Puts a local datagram socket named for `port` (0: a free one above 49151) in fd's place,
// keeping its descriptor flags and status and its time limits. Returns 0 or a Darwin errno.
int lo_convert(int fd, uint32_t port) {
  if (mkdir(path::shm_dir(), 0777) != 0 && errno != EEXIST) return d::err(errno);
  int s = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (s < 0) return d::err(errno);
  for (int opt : {SO_RCVTIMEO, SO_SNDTIMEO}) {
    timeval limit{};
    socklen_t n = sizeof limit;
    if (getsockopt(fd, SOL_SOCKET, opt, &limit, &n) == 0) setsockopt(s, SOL_SOCKET, opt, &limit, n);
  }
  LoDir dir;
  sockaddr_un un{};
  socklen_t len = 0;
  uint32_t bound = 0;
  int error = EADDRINUSE;
  for (int attempt = 0; attempt < 64 && !bound; ++attempt) {
    uint32_t p = port;
    if (!p) {
      uint16_t r = 0;
      if (getrandom(&r, sizeof r, 0) != sizeof r) r = static_cast<uint16_t>(attempt * 977);
      p = 49152 + r % 16384;
    }
    if (!lo_name(p, &un, &len, dir)) { error = errno; break; }
    shm::Hold hold(lo_lock());
    if (bind(s, reinterpret_cast<sockaddr*>(&un), len) == 0) { bound = p; break; }
    if ((error = errno) != EADDRINUSE) break;
    if (lo_stale(un, len) && unlink(un.sun_path) == 0 && bind(s, reinterpret_cast<sockaddr*>(&un), len) == 0) {
      bound = p;
      break;
    }
    if (port) break;
  }
  if (!bound) {
    close(s);
    return d::err(error);
  }
  // The process's other descriptors for the socket (dup before its first datagram) are
  // the new socket too, as they share one socket under Darwin. (Another process's, after a
  // fork, keep the old one.)
  std::vector<int> aliases;
  struct stat old{};
  if (fstat(fd, &old) != 0) {
    int e = errno;
    unlink(un.sun_path);
    close(s);
    return d::err(e);
  }
  {
    if (DIR* dir = opendir("/proc/self/fd")) {
      while (dirent* e = readdir(dir)) {
        int other = atoi(e->d_name);
        struct stat st{};
        if (e->d_name[0] == '.' || other == fd || other == dirfd(dir) || other == s) continue;
        if (fstat(other, &st) == 0 && st.st_ino == old.st_ino && st.st_dev == old.st_dev) aliases.push_back(other);
      }
      closedir(dir);
    }
  }
  int status = fcntl(fd, F_GETFL);
  const int carry = status >= 0 ? (status & (O_NONBLOCK | O_NOATIME)) : 0;
  // Set status before publishing any duplicate. Descriptor flags are per fd.
  if (status < 0 || (carry && fcntl(s, F_SETFL, carry) < 0)) {
    int e = errno;
    unlink(un.sun_path);
    close(s);
    return d::err(e);
  }
  g_lo_peers[bound] = 0;
  g_has_loopback = true;
  aliases.insert(aliases.begin(), fd);
  for (size_t i = 0; i < aliases.size(); ++i) {
    bool replaced = false;
    if (trap::replace_matching_slot) {
      // Invalidate before replacement so converted aliases (including private kevent
      // duplicates closed outside net_fd_closed) fall back to live probing cleanly.
      clear_local_dgram(aliases[i]);
      replaced = trap::replace_matching_slot(s, aliases[i], old.st_dev, old.st_ino) == 0;
    } else {
      int flags = fcntl(aliases[i], F_GETFD);
      struct stat current{};
      bool same = flags >= 0 && !fstat(aliases[i], &current) &&
                  current.st_dev == old.st_dev && current.st_ino == old.st_ino;
      if (same) clear_local_dgram(aliases[i]);
      if (!same) errno = EBADF;
      replaced = same && dup3(s, aliases[i], (flags & FD_CLOEXEC) ? O_CLOEXEC : 0) >= 0;
    }
    if (!replaced) {
      if (i) continue;  // an alias closed meanwhile
      int e = errno;
      unlink(un.sun_path);
      close(s);
      return d::err(e);
    }
    kevent::fd_replaced(aliases[i]);
  }
  close(s);
  return 0;
}

bool is_ipv6_link_scoped(const uint8_t a6[16]) {
  return (a6[0] == 0xfe && (a6[1] & 0xc0) == 0x80) ||
         (a6[0] == 0xff && ((a6[1] & 0x0f) == 0x01 || (a6[1] & 0x0f) == 0x02));
}

// IPv4 and IPv6 have the same layout after Darwin's length and family bytes. A local
// (AF_UNIX) address names a guest path, which is the host path under the root.
struct Address {
  sockaddr_storage storage{};
  socklen_t len = sizeof storage;
  int dir = -1;  // a local address's directory, where its host path is too long (read_local)

  LoDir lo_dir;
  Address() = default;
  Address(const Address&) = delete;
  Address& operator=(const Address&) = delete;
  ~Address() {
    if (dir >= 0) close(dir);
  }

  sockaddr* ptr() { return reinterpret_cast<sockaddr*>(&storage); }

  // for_bind: the address a socket is bound to (a last symbolic link is not followed).
  int read(uint64_t addr, uint32_t size, bool for_bind = false) {
    if (size < 2) return d::EINVAL_;
    if (!vm::range_in_guest(addr, size)) return d::EFAULT_;
    uint8_t hdr[2];
    if (!copy_in(hdr, addr, sizeof hdr)) return d::EFAULT_;
    if (hdr[1] == 1) {
      uint32_t room = std::min(size - 2, kDarwinUnixPath);
      char buf[kDarwinUnixPath];
      if (room && !copy_in(buf, addr + 2, room)) return d::EFAULT_;
      return read_local(buf, room, for_bind);
    }
    int family = hdr[1] == 2 ? AF_INET : hdr[1] == 30 ? AF_INET6 : AF_UNSPEC;
    if (!family) return d::EAFNOSUPPORT_;
    len = family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    if (size < len) return d::EINVAL_;
    if (!copy_in(&storage, addr, len)) return d::EFAULT_;
    storage.ss_family = family;
    if (family == AF_INET6) {
      auto* sin6 = reinterpret_cast<sockaddr_in6*>(&storage);
      if (is_ipv6_link_scoped(sin6->sin6_addr.s6_addr)) {
        uint16_t kame_scope = (static_cast<uint16_t>(sin6->sin6_addr.s6_addr[2]) << 8) |
                              sin6->sin6_addr.s6_addr[3];
        if (kame_scope != 0) {
          if (sin6->sin6_scope_id == 0) sin6->sin6_scope_id = kame_scope;
          sin6->sin6_addr.s6_addr[2] = 0;
          sin6->sin6_addr.s6_addr[3] = 0;
        }
        sin6->sin6_scope_id = guest_ifindex_to_host(sin6->sin6_scope_id);
      }
    }
    return 0;
  }

  // The guest path, resolved inside the root (symbolic links included; unlike other paths,
  // never to one of the host's device nodes): connect and send follow a last link to the
  // socket, bind does not, as Darwin's. Where the host path does not fit Linux's sun_path
  // (108 bytes, of which the root takes its share), the address names the socket through
  // its directory, held open while the address lives: /proc/self/fd/N/name.
  int read_local(const char* guest, uint32_t room, bool for_bind) {
    auto& un = reinterpret_cast<sockaddr_un&>(storage);
    un.sun_family = AF_UNIX;
    room = std::min(room, kDarwinUnixPath);
    size_t n = strnlen(guest, room);
    if (n == 0) {  // unnamed
      len = offsetof(sockaddr_un, sun_path);
      return 0;
    }
    char name[kDarwinUnixPath + 1];
    memcpy(name, guest, n);
    name[n] = 0;
    char ignored[path::kMax], resolved[path::kMax];
    if (int e = path::resolve(name, !for_bind, ignored, resolved)) return e;
    std::string host(path::root(), path::root_len());
    host += resolved;
    if (host.size() < sizeof un.sun_path) {
      memcpy(un.sun_path, host.c_str(), host.size() + 1);
      len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + host.size() + 1);
      return 0;
    }
    size_t slash = host.rfind('/');
    std::string parent = host.substr(0, slash ? slash : 1);
    dir = open(parent.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) return d::err(errno);
    int m = snprintf(un.sun_path, sizeof un.sun_path, "/proc/self/fd/%d/%s", dir,
                     host.c_str() + slash + 1);
    if (m < 0 || static_cast<size_t>(m) >= sizeof un.sun_path) return d::ENAMETOOLONG_;
    len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + m + 1);
    return 0;
  }

  bool write(uint64_t dst, uint32_t* size) {
    if (storage.ss_family == AF_UNIX) {
      const auto& un = reinterpret_cast<const sockaddr_un&>(storage);
      int port = lo_port(un.sun_path, len > offsetof(sockaddr_un, sun_path) ? len - offsetof(sockaddr_un, sun_path) : 0);
      if (port < 0) return write_local(dst, size);
      uint8_t in[16] = {16, 2, uint8_t(port >> 8), uint8_t(port), 127, 0, 0, 1};
      uint32_t to_copy = std::min(*size, 16u);
      if (to_copy && !copy_out(dst, in, to_copy)) return false;
      *size = 16;
      return true;
    }
    if (storage.ss_family != AF_INET && storage.ss_family != AF_INET6) {
      *size = 0;
      return true;
    }
    uint8_t family = storage.ss_family == AF_INET ? 2 : 30;
    uint8_t tmp[sizeof(sockaddr_storage)] = {};
    socklen_t copy_len = std::min<socklen_t>(len, sizeof tmp);
    memcpy(tmp, &storage, copy_len);
    tmp[0] = static_cast<uint8_t>(copy_len);
    tmp[1] = family;
    if (storage.ss_family == AF_INET6 && copy_len >= sizeof(sockaddr_in6)) {
      auto* sin6 = reinterpret_cast<sockaddr_in6*>(tmp);
      if (is_ipv6_link_scoped(sin6->sin6_addr.s6_addr) && sin6->sin6_scope_id != 0) {
        sin6->sin6_scope_id = host_ifindex_to_guest(sin6->sin6_scope_id);
      }
    }
    uint32_t to_copy = std::min(*size, static_cast<uint32_t>(copy_len));
    if (to_copy && !copy_out(dst, tmp, to_copy)) return false;
    *size = copy_len;
    return true;
  }

  bool write_guest(uint64_t dst, uint64_t len_addr) {
    uint32_t cap = 0;
    if (!copy_in(&cap, len_addr, sizeof cap)) return false;
    if (!write(dst, &cap)) return false;
    return copy_out(len_addr, &cap, sizeof cap);
  }

  // The guest's name for a host path under the root; outside it, unnamed, or named through
  // its directory (read_local), no path.
  bool write_local(uint64_t dst, uint32_t* size) {
    const auto& un = reinterpret_cast<const sockaddr_un&>(storage);
    uint8_t out[kDarwinUnixSize] = {};
    uint32_t n = 2;
    size_t have = len > offsetof(sockaddr_un, sun_path) ? len - offsetof(sockaddr_un, sun_path) : 0;
    std::string_view host(un.sun_path, strnlen(un.sun_path, have));
    std::string_view root(path::root(), path::root_len());
    if (!host.empty() && host.starts_with(root) &&
        (host.size() == root.size() || host[root.size()] == '/')) {
      std::string_view guest = host.substr(root.size());
      if (guest.empty()) guest = "/";
      if (guest.size() < kDarwinUnixPath) {
        memcpy(out + 2, guest.data(), guest.size());
        n = static_cast<uint32_t>(2 + guest.size() + 1);
      }
    }
    out[0] = static_cast<uint8_t>(n);
    out[1] = 1;
    uint32_t to_copy = std::min(*size, n);
    if (to_copy && !copy_out(dst, out, to_copy)) return false;
    *size = n;
    return true;
  }
};

// An IPv4 address as the dual-stack socket of an AF_MULTIPATH one takes it, and back.
void map_ipv4(Address& a) {
  sockaddr_in in = reinterpret_cast<const sockaddr_in&>(a.storage);
  sockaddr_in6 in6{};
  in6.sin6_family = AF_INET6;
  in6.sin6_port = in.sin_port;
  in6.sin6_addr.s6_addr[10] = in6.sin6_addr.s6_addr[11] = 0xff;
  memcpy(&in6.sin6_addr.s6_addr[12], &in.sin_addr, 4);
  memcpy(&a.storage, &in6, sizeof in6);
  a.len = sizeof in6;
}

void unmap_ipv4(Address& a) {
  if (a.storage.ss_family != AF_INET6) return;
  sockaddr_in6 in6 = reinterpret_cast<const sockaddr_in6&>(a.storage);
  if (!IN6_IS_ADDR_V4MAPPED(&in6.sin6_addr)) return;
  sockaddr_in in{};
  in.sin_family = AF_INET;
  in.sin_port = in6.sin6_port;
  memcpy(&in.sin_addr, &in6.sin6_addr.s6_addr[12], 4);
  memset(&a.storage, 0, sizeof a.storage);
  memcpy(&a.storage, &in, sizeof in);
  a.len = sizeof in;
}

// A datagram socket's bind, connect or send to `dst` on a private loopback port (lo_convert):
// makes the socket one where needed and dst its local name (an AF_UNIX address, lo_routed).
// *done: the bind is made. Returns 0 or a Darwin errno.
int lo_route(int fd, Address& dst, bool binding, bool* done) {
  *done = false;
  if (dst.storage.ss_family != AF_INET) return 0;
  const auto& in = reinterpret_cast<const sockaddr_in&>(dst.storage);
  uint32_t port = ntohs(in.sin_port), ip = ntohl(in.sin_addr.s_addr);
  bool loop = ip == kLoopback;
  if (!binding && !loop) {
    // Most datagrams: only a socket already made private has anything to refuse.
    int domain = 0;
    socklen_t n = sizeof domain;
    if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &n) == 0 && domain == AF_UNIX && lo_bound_port(fd) >= 0)
      return d::err(ENETUNREACH);  // nothing but the device itself is reachable from it
    return 0;
  }
  int own = lo_bound_port(fd);
  if (binding) {
    if (own >= 0) return d::EINVAL_;
    // Loopback addresses only: a wildcard bind (configd's DHCP client on 68, timed's NTP on
    // 123) is for the network outside, which such a socket could not reach.
    if (!port || port >= kLoPrivileged || !loop || !inet_udp(fd)) return 0;
    *done = true;
    return lo_convert(fd, port);
  }
  if (own < 0) {
    // A private port makes the socket private, before its server is there too (a resolver's
    // client asks again on the same socket); any other port is the host's.
    if (!port || port >= kLoPrivileged || !inet_udp(fd)) return 0;
    // A socket already bound keeps its port where it can, for the answers.
    sockaddr_in self{};
    socklen_t self_len = sizeof self;
    uint32_t keep = getsockname(fd, reinterpret_cast<sockaddr*>(&self), &self_len) == 0 &&
                    self.sin_family == AF_INET ? ntohs(self.sin_port) : 0;
    int e = lo_convert(fd, keep);
    if (e && keep) e = lo_convert(fd, 0);
    if (e) return e;
  }
  auto& un = reinterpret_cast<sockaddr_un&>(dst.storage);
  return lo_name(port, &un, &dst.len, dst.lo_dir) ? 0 : d::err(errno);
}

bool lo_routed(const Address& dst) { return dst.storage.ss_family == AF_UNIX && dst.dir < 0 && lo_port(
    reinterpret_cast<const sockaddr_un&>(dst.storage).sun_path, sizeof(sockaddr_un) - offsetof(sockaddr_un, sun_path)) >= 0; }

// A send to a private port: a port with no server (no name, or a name left behind) drops the
// datagram, as UDP does on a port nobody has.
Sys lo_sent(const Address& dst, bool dgram, long r, size_t size) {
  if (r < 0 && (errno == ENOENT || errno == ECONNREFUSED) && lo_routed(dst)) return Sys::ok(size);
  return sent(dgram, r);
}

// A connect to a private port: a port with no server is refused at once (Darwin's UDP
// connect succeeds, and the first answer after it is the refusal); the socket keeps the port
// for its sends all the same (net_lo_reconnect).
Sys lo_connected(int fd, const Address& dst, Sys r) {
  if (!lo_routed(dst)) return r;
  int own = lo_bound_port(fd);
  int port = lo_port(reinterpret_cast<const sockaddr_un&>(dst.storage).sun_path, sizeof(sockaddr_un::sun_path));
  if (own >= 0 && port > 0) g_lo_peers[own] = static_cast<uint16_t>(port);
  if (r.err == d::err(ENOENT)) return Sys::fail(d::err(ECONNREFUSED));
  return r;
}

// Darwin AF_UNIX SOL_LOCAL (level 0) peer identity options (XNU bsd/sys/un.h) and
// struct xucred layout (XNU bsd/sys/ucred.h).
constexpr int kLocalPeerCred = 1;       // LOCAL_PEERCRED -> struct xucred (76 bytes)
constexpr int kLocalPeerPid = 2;        // LOCAL_PEERPID  -> pid_t (int32_t, 4 bytes)
constexpr int kLocalPeerEpid = 3;       // LOCAL_PEEREPID -> pid_t (int32_t, 4 bytes)
constexpr int kLocalPeerToken = 6;      // LOCAL_PEERTOKEN -> audit_token_t (32 bytes)
constexpr uint32_t kXucredVersion = 0;  // XUCRED_VERSION

struct DarwinXucred {
  uint32_t cr_version;
  uint32_t cr_uid;
  int16_t cr_ngroups;
  int16_t pad;
  uint32_t cr_groups[16];
};
static_assert(sizeof(DarwinXucred) == 76);
static_assert(offsetof(DarwinXucred, cr_version) == 0);
static_assert(offsetof(DarwinXucred, cr_uid) == 4);
static_assert(offsetof(DarwinXucred, cr_ngroups) == 8);
static_assert(offsetof(DarwinXucred, cr_groups) == 12);

DarwinXucred make_darwin_xucred(const proc::Cred& cr) {
  DarwinXucred xu{};
  xu.cr_version = kXucredVersion;
  xu.cr_uid = cr.euid;
  uint32_t groups[16] = {};
  const uint32_t ng = proc::group_list(cr, groups);
  xu.cr_ngroups = static_cast<int16_t>(ng);
  for (uint32_t i = 0; i < ng; ++i) xu.cr_groups[i] = groups[i];
  return xu;
}

// Shared-memory AF_UNIX peer identity table (proc::shared_slot("unix-peers")).
// Captures connection-time xucred (immutable across peer privilege drops, closes, and exits
// as XNU's UNP_HAVEPC/unp_peercred), distinguishes guest peers from external host peers
// (preserving ESRCH for Android panel connections to guest/panel/mac-input.c), and records
// bound pathname SOCK_DGRAM targets (which Linux does not populate in SO_PEERCRED).
// Reference-counted per Linux open file description AND per owning monotonic guest PID (so
// process exit or SIGKILL reclaims every unclosed ref cleanly), plus pooled doubly-linked
// InFlightRef records tying queued SCM_RIGHTS messages to both target and receiving carrier.
// Live snapshots are never silently evicted.
// Lock order: g_meta_lock -> tbl->lock. Never call proc::* or blocking syscalls while holding lock.
struct UnixPeerTable {
  shm::Lock lock;
  uint64_t next_seq;
  std::atomic<uint64_t> in_flight_rights_count;

  static constexpr size_t kMaxBound = 2048;
  static constexpr size_t kBoundHashMask = kMaxBound - 1;
  static constexpr size_t kMaxPending = 1024;
  static constexpr size_t kMaxConn = 16384;
  static constexpr size_t kConnHashMask = kMaxConn - 1;
  static constexpr size_t kMaxOwners = 1024;
  static constexpr size_t kOwnerHashMask = kMaxOwners - 1;
  static constexpr size_t kMaxRefNodes = 32768;
  static constexpr size_t kRefHashMask = kMaxRefNodes - 1;
  static constexpr size_t kMaxInFlightRefs = 8192;

  static constexpr uint8_t kCarrierConn = 0;
  static constexpr uint8_t kCarrierBound = 1;
  static constexpr uint8_t kCarrierPending = 2;
  static constexpr uint8_t kCarrierDetached = 0xff;

  uint32_t bound_free_head;
  uint32_t bound_high_water;
  uint32_t bound_count;
  uint32_t pending_free_head;
  uint32_t pending_high_water;
  uint32_t pending_count;
  uint32_t conn_free_head;
  uint32_t conn_high_water;
  uint32_t conn_count;
  uint32_t owner_free_head;
  uint32_t owner_high_water;
  uint32_t owner_count;
  uint32_t ref_free_head;
  uint32_t ref_high_water;
  uint32_t ref_count;
  uint32_t inflight_free_head;
  uint32_t inflight_high_water;
  uint32_t inflight_count;
  uint32_t pad0;

  struct Bound {
    uint64_t seq;  // 0 = free
    uint64_t path_dev;
    uint64_t path_ino;
    uint64_t sock_dev;
    uint64_t sock_ino;
    uint32_t refs;
    uint32_t in_flight_refs;
    uint32_t sock_hash_next;  // index + 1 (also free-list link)
    uint32_t path_hash_next;  // index + 1
    uint32_t pending_head;    // index + 1 (0 = empty)
    uint32_t pending_tail;    // index + 1 (0 = empty)
    uint32_t in_flight_head;  // index + 1 in inflight_nodes (0 = empty)
    uint32_t queued_head;     // index + 1 in inflight_nodes (0 = empty)
    int32_t host_pid;
    uint8_t is_dgram;
    uint8_t closed;
    uint8_t unhashed;
    uint8_t pad0;
    DarwinXucred xucred;
  };

  struct PendingConn {
    uint64_t seq;  // 0 = free
    uint64_t srv_bound_seq;
    uint64_t path_dev;
    uint64_t path_ino;
    uint64_t cli_dev;
    uint64_t cli_ino;
    uint64_t cli_conn_seq;
    uint32_t cli_conn_idx;  // index + 1 (0 = none)
    uint32_t next;          // index + 1 in Bound pending list (also free-list link)
    uint32_t prev;          // index + 1 in Bound pending list
    uint32_t queued_head;   // index + 1 in inflight_nodes (0 = empty)
    int32_t host_pid;
    uint8_t cli_closed;
    uint8_t cli_shut_rdwr;
    uint16_t pad;
    DarwinXucred xucred;
  };

  struct Conn {
    uint64_t seq;  // 0 = free
    uint64_t sock_dev;
    uint64_t sock_ino;
    uint64_t peer_dev;
    uint64_t peer_ino;
    uint64_t peer_bound_seq;
    uint64_t peer_conn_seq;
    uint64_t pending_seq;
    uint32_t peer_idx;        // index + 1 (0 = unlinked)
    uint32_t pending_idx;     // index + 1 (0 = none)
    uint32_t hash_next;       // index + 1 (also free-list link)
    uint32_t refs;
    uint32_t in_flight_refs;
    uint32_t in_flight_head;  // index + 1 in inflight_nodes (0 = empty)
    uint32_t queued_head;     // index + 1 in inflight_nodes (0 = empty)
    int32_t peer_host_pid;
    uint8_t has_xucred;
    uint8_t has_dgram_peer;
    uint8_t peer_is_guest;
    uint8_t peer_closed;
    uint8_t self_shut_rdwr;
    uint8_t peer_shut_rdwr;
    uint8_t unhashed;
    uint8_t pad0;
    DarwinXucred xucred;
  };

  struct Owner {
    int32_t owner_pid;   // 0 = free; monotonic guest PID (or negative staging key during fork)
    uint32_t head;       // index + 1 in ref_nodes (0 = empty)
    uint32_t hash_next;  // index + 1 in owner_hash (also free-list link)
    uint32_t pad;
  };

  struct RefNode {
    uint64_t target_seq;  // 0 = free
    int32_t owner_pid;
    uint32_t target_idx;  // index + 1 in bound[] or conn[]
    uint32_t refs;
    uint32_t is_bound;    // 1 = bound, 0 = conn
    uint32_t proc_next;   // index + 1 in owner list (also free-list link)
    uint32_t proc_prev;   // index + 1 in owner list
    uint32_t hash_next;   // index + 1 in ref_hash
    uint32_t pad;
  };

  struct InFlightRef {
    uint64_t seq;          // 0 = free
    uint64_t target_seq;
    uint64_t carrier_seq;
    uint32_t target_idx;   // index + 1 in bound[] or conn[]
    uint32_t carrier_idx;  // index + 1 in conn[], bound[], or pending[]
    uint32_t target_next;  // index + 1 (also free-list link)
    uint32_t target_prev;
    uint32_t carrier_next;
    uint32_t carrier_prev;
    uint8_t is_bound;      // 1 = bound, 0 = conn
    uint8_t carrier_kind;  // kCarrierConn / kCarrierBound / kCarrierPending / kCarrierDetached
    uint16_t pad;
  };

  static constexpr size_t kDgramConnectLocks = 256;

  uint32_t bound_sock_hash[kMaxBound];
  uint32_t bound_path_hash[kMaxBound];
  uint32_t conn_hash[kMaxConn];
  uint32_t owner_hash[kMaxOwners];
  uint32_t ref_hash[kMaxRefNodes];
  // Separate lock arrays keep Bound/Conn trivially assignable for slot clearing.
  // Lock order: bound_accept_locks / dgram_connect_locks -> g_meta_lock -> tbl->lock.
  shm::Lock bound_accept_locks[kMaxBound];
  shm::Lock dgram_connect_locks[kDgramConnectLocks];
  Bound bound[kMaxBound];
  PendingConn pending[kMaxPending];
  Conn conn[kMaxConn];
  Owner owners[kMaxOwners];
  RefNode ref_nodes[kMaxRefNodes];
  InFlightRef inflight_nodes[kMaxInFlightRefs];
};
static_assert(sizeof(UnixPeerTable) <= 6 * 1024 * 1024);

// Lock-free cache (avoid function-local static __cxa_guard_acquire across fork).
std::atomic<UnixPeerTable*> g_unix_peers{nullptr};

UnixPeerTable* unix_peers() {
  UnixPeerTable* tbl = g_unix_peers.load(std::memory_order_acquire);
  if (!tbl) {
    tbl = static_cast<UnixPeerTable*>(proc::shared_slot("unix-peers", sizeof(UnixPeerTable)));
    if (tbl) g_unix_peers.store(tbl, std::memory_order_release);
  }
  return tbl;
}

// Per-process, per-listener connect-ordering gate using futex (no std::condition_variable,
// avoiding POSIX UB across fork()). Honors O_NONBLOCK (EAGAIN) and signal interruption (EINTR).
// Never hold mu across connect() or acquire tbl->lock while holding mu.
struct ConnOrderState {
  std::mutex mu;
  std::atomic<uint32_t> wait_seq{0};
  pid_t owner_pid = 0;
  std::vector<uint64_t> active_bound_seqs;
};
ConnOrderState g_conn_order;

struct ConnOrderGuard {
  uint64_t bound_seq = 0;
  bool acquired = false;
  int error = 0;

  ConnOrderGuard(int fd, uint64_t seq) : bound_seq(seq) {
    if (!bound_seq) return;
    const bool nonblock = (fcntl(fd, F_GETFL) & O_NONBLOCK) != 0;
    const pid_t pid = getpid();
    for (;;) {
      uint32_t cur_seq = 0;
      {
        std::lock_guard<std::mutex> lock(g_conn_order.mu);
        if (g_conn_order.owner_pid != pid) {
          g_conn_order.active_bound_seqs.clear();
          g_conn_order.owner_pid = pid;
        }
        if (std::find(g_conn_order.active_bound_seqs.begin(),
                      g_conn_order.active_bound_seqs.end(), bound_seq) ==
            g_conn_order.active_bound_seqs.end()) {
          g_conn_order.active_bound_seqs.push_back(bound_seq);
          acquired = true;
          return;
        }
        if (nonblock) {
          error = d::EAGAIN_;
          return;
        }
        cur_seq = g_conn_order.wait_seq.load(std::memory_order_acquire);
      }
      bool interrupted = false;
      threads::BlockingGuard bg(true);
      shm::wait(&g_conn_order.wait_seq, cur_seq, -1, &interrupted);
      if (interrupted) {
        error = d::EINTR_;
        return;
      }
    }
  }
  ~ConnOrderGuard() {
    if (!acquired) return;
    {
      std::lock_guard<std::mutex> lock(g_conn_order.mu);
      if (g_conn_order.owner_pid == getpid()) {
        auto& v = g_conn_order.active_bound_seqs;
        auto it = std::find(v.begin(), v.end(), bound_seq);
        if (it != v.end()) v.erase(it);
        g_conn_order.wait_seq.fetch_add(1, std::memory_order_release);
      }
    }
    shm::futex_wake_all(&g_conn_order.wait_seq);
  }
  ConnOrderGuard(const ConnOrderGuard&) = delete;
  ConnOrderGuard& operator=(const ConnOrderGuard&) = delete;
};

struct UnixRefToken {
  uint64_t dev = 0;
  uint64_t ino = 0;
  uint32_t bound_idx = 0;
  uint64_t bound_seq = 0;
  uint32_t conn_idx = 0;
  uint64_t conn_seq = 0;
};
struct ForkBumpedRef {
  SocketMeta* meta = nullptr;
  UnixRefToken tok{};
};
struct ForkFailedMeta {
  SocketMeta* meta = nullptr;
  bool is_bound = false;
};
// Guarded by g_meta_lock across necp_before_fork() -> fork() -> necp_after_fork().
std::vector<ForkBumpedRef> g_fork_bumped_refs;
std::vector<ForkFailedMeta> g_fork_failed_meta;
int32_t g_fork_parent_pid = 0;
int32_t g_fork_child_pid = 0;

size_t unix_hash_id(uint64_t dev, uint64_t ino) {
  uint64_t x = dev * 0x9e3779b97f4a7c15ull ^ (ino + 0xbf58476d1ce4e5b9ull);
  x ^= x >> 30;
  x *= 0xbf58476d1ce4e5b9ull;
  x ^= x >> 27;
  x *= 0x94d049bb133111ebull;
  x ^= x >> 31;
  return static_cast<size_t>(x);
}

size_t unix_hash_ref(int32_t owner_pid, uint32_t is_bound, uint32_t target_idx, uint64_t target_seq) {
  uint64_t a = (static_cast<uint64_t>(static_cast<uint32_t>(owner_pid)) << 32) ^
               (static_cast<uint64_t>(target_idx) << 1) ^ (is_bound ? 1ull : 0ull);
  return unix_hash_id(a, target_seq);
}

bool sock_id(int fd, uint64_t* dev, uint64_t* ino) {
  struct stat st{};
  if (fd < 0 || fstat(fd, &st) != 0) return false;
  *dev = static_cast<uint64_t>(st.st_dev);
  *ino = static_cast<uint64_t>(st.st_ino);
  return true;
}

void meta_cache_unix_id(SocketMeta& m, uint64_t dev, uint64_t ino) {
  m.unix_sock_dev.store(dev, std::memory_order_relaxed);
  m.unix_sock_ino.store(ino, std::memory_order_release);
}

bool unix_path_id(const Address& addr, uint64_t* dev, uint64_t* ino) {
  if (addr.storage.ss_family != AF_UNIX || lo_routed(addr)) return false;
  if (addr.len <= offsetof(sockaddr_un, sun_path)) return false;
  const auto& un = reinterpret_cast<const sockaddr_un&>(addr.storage);
  if (!un.sun_path[0]) return false;
  char path_buf[sizeof(un.sun_path) + 1] = {};
  size_t max_n = std::min<size_t>(addr.len - offsetof(sockaddr_un, sun_path), sizeof un.sun_path);
  memcpy(path_buf, un.sun_path, max_n);
  struct stat st{};
  if (stat(path_buf, &st) != 0) return false;
  *dev = static_cast<uint64_t>(st.st_dev);
  *ino = static_cast<uint64_t>(st.st_ino);
  return true;
}

uint32_t unix_find_bound_sock_locked(UnixPeerTable& t, uint64_t dev, uint64_t ino) {
  uint32_t cur = t.bound_sock_hash[unix_hash_id(dev, ino) & UnixPeerTable::kBoundHashMask];
  while (cur) {
    auto& b = t.bound[cur - 1];
    if (b.seq && b.sock_dev == dev && b.sock_ino == ino) return cur;
    cur = b.sock_hash_next;
  }
  return 0;
}

uint32_t unix_find_bound_path_locked(UnixPeerTable& t, uint64_t pdev, uint64_t pino,
                                     int want_dgram = -1) {
  uint32_t best = 0;
  uint32_t cur = t.bound_path_hash[unix_hash_id(pdev, pino) & UnixPeerTable::kBoundHashMask];
  while (cur) {
    auto& b = t.bound[cur - 1];
    if (b.seq && b.path_dev == pdev && b.path_ino == pino &&
        (want_dgram < 0 || b.is_dgram == want_dgram)) {
      if (!best) {
        best = cur;
      } else {
        const auto& prev = t.bound[best - 1];
        if ((prev.closed && !b.closed) || (prev.closed == b.closed && b.seq > prev.seq)) best = cur;
      }
    }
    cur = b.path_hash_next;
  }
  return best;
}

uint32_t unix_find_conn_sock_locked(UnixPeerTable& t, uint64_t dev, uint64_t ino) {
  uint32_t cur = t.conn_hash[unix_hash_id(dev, ino) & UnixPeerTable::kConnHashMask];
  while (cur) {
    auto& c = t.conn[cur - 1];
    if (c.seq && c.sock_dev == dev && c.sock_ino == ino) return cur;
    cur = c.hash_next;
  }
  return 0;
}

void unix_hash_insert_bound_locked(UnixPeerTable& t, uint32_t idx) {
  auto& b = t.bound[idx - 1];
  uint32_t& sb = t.bound_sock_hash[unix_hash_id(b.sock_dev, b.sock_ino) & UnixPeerTable::kBoundHashMask];
  b.sock_hash_next = sb;
  sb = idx;
  uint32_t& pb = t.bound_path_hash[unix_hash_id(b.path_dev, b.path_ino) & UnixPeerTable::kBoundHashMask];
  b.path_hash_next = pb;
  pb = idx;
  b.unhashed = 0;
}

void unix_hash_remove_bound_locked(UnixPeerTable& t, uint32_t idx) {
  auto& b = t.bound[idx - 1];
  if (b.unhashed) return;
  uint32_t* sp = &t.bound_sock_hash[unix_hash_id(b.sock_dev, b.sock_ino) & UnixPeerTable::kBoundHashMask];
  while (*sp) {
    if (*sp == idx) { *sp = b.sock_hash_next; break; }
    sp = &t.bound[*sp - 1].sock_hash_next;
  }
  uint32_t* pp = &t.bound_path_hash[unix_hash_id(b.path_dev, b.path_ino) & UnixPeerTable::kBoundHashMask];
  while (*pp) {
    if (*pp == idx) { *pp = b.path_hash_next; break; }
    pp = &t.bound[*pp - 1].path_hash_next;
  }
  b.sock_hash_next = 0;
  b.path_hash_next = 0;
  b.unhashed = 1;
}

void unix_hash_insert_conn_locked(UnixPeerTable& t, uint32_t idx) {
  auto& c = t.conn[idx - 1];
  uint32_t& hb = t.conn_hash[unix_hash_id(c.sock_dev, c.sock_ino) & UnixPeerTable::kConnHashMask];
  c.hash_next = hb;
  hb = idx;
  c.unhashed = 0;
}

void unix_hash_remove_conn_locked(UnixPeerTable& t, uint32_t idx) {
  auto& c = t.conn[idx - 1];
  if (c.unhashed) return;
  uint32_t* hp = &t.conn_hash[unix_hash_id(c.sock_dev, c.sock_ino) & UnixPeerTable::kConnHashMask];
  while (*hp) {
    if (*hp == idx) { *hp = c.hash_next; break; }
    hp = &t.conn[*hp - 1].hash_next;
  }
  c.hash_next = 0;
  c.unhashed = 1;
}

void unix_unhash_stale_conn_locked(UnixPeerTable& t, uint64_t dev, uint64_t ino) {
  while (uint32_t old = unix_find_conn_sock_locked(t, dev, ino))
    unix_hash_remove_conn_locked(t, old);
}

void unix_unhash_stale_bound_locked(UnixPeerTable& t, uint64_t dev, uint64_t ino) {
  while (uint32_t old = unix_find_bound_sock_locked(t, dev, ino))
    unix_hash_remove_bound_locked(t, old);
}

uint32_t unix_alloc_bound_locked(UnixPeerTable& t) {
  uint32_t idx = 0;
  if (t.bound_free_head) {
    idx = t.bound_free_head;
    t.bound_free_head = t.bound[idx - 1].sock_hash_next;
  } else if (t.bound_high_water < UnixPeerTable::kMaxBound) {
    idx = ++t.bound_high_water;
  }
  if (idx) {
    t.bound[idx - 1] = {};
    ++t.bound_count;
  }
  return idx;
}

void unix_return_bound_slot_locked(UnixPeerTable& t, uint32_t idx) {
  auto& b = t.bound[idx - 1];
  b = {};
  b.sock_hash_next = t.bound_free_head;
  t.bound_free_head = idx;
  if (t.bound_count) --t.bound_count;
}

uint32_t unix_alloc_pending_locked(UnixPeerTable& t) {
  uint32_t idx = 0;
  if (t.pending_free_head) {
    idx = t.pending_free_head;
    t.pending_free_head = t.pending[idx - 1].next;
  } else if (t.pending_high_water < UnixPeerTable::kMaxPending) {
    idx = ++t.pending_high_water;
  }
  if (idx) {
    t.pending[idx - 1] = {};
    ++t.pending_count;
  }
  return idx;
}

void unix_drain_inflight_list_locked(UnixPeerTable& t, uint32_t head);

void unix_free_pending_locked(UnixPeerTable& t, uint32_t idx) {
  auto& p = t.pending[idx - 1];
  const uint32_t q = p.queued_head;
  p = {};
  p.next = t.pending_free_head;
  t.pending_free_head = idx;
  if (t.pending_count) --t.pending_count;
  if (q) unix_drain_inflight_list_locked(t, q);
}

void unix_pending_push_tail_locked(UnixPeerTable& t, UnixPeerTable::Bound& b, uint32_t idx) {
  auto& p = t.pending[idx - 1];
  p.prev = b.pending_tail;
  p.next = 0;
  if (b.pending_tail) t.pending[b.pending_tail - 1].next = idx;
  else b.pending_head = idx;
  b.pending_tail = idx;
}

void unix_pending_unlink_locked(UnixPeerTable& t, UnixPeerTable::Bound& b, uint32_t idx) {
  auto& p = t.pending[idx - 1];
  if (p.prev) t.pending[p.prev - 1].next = p.next;
  else b.pending_head = p.next;
  if (p.next) t.pending[p.next - 1].prev = p.prev;
  else b.pending_tail = p.prev;
  p.prev = 0;
  p.next = 0;
}

uint32_t unix_alloc_conn_locked(UnixPeerTable& t) {
  uint32_t idx = 0;
  if (t.conn_free_head) {
    idx = t.conn_free_head;
    t.conn_free_head = t.conn[idx - 1].hash_next;
  } else if (t.conn_high_water < UnixPeerTable::kMaxConn) {
    idx = ++t.conn_high_water;
  }
  if (idx) {
    t.conn[idx - 1] = {};
    ++t.conn_count;
  }
  return idx;
}

void unix_return_conn_slot_locked(UnixPeerTable& t, uint32_t idx) {
  auto& c = t.conn[idx - 1];
  c = {};
  c.hash_next = t.conn_free_head;
  t.conn_free_head = idx;
  if (t.conn_count) --t.conn_count;
}

uint32_t unix_find_owner_locked(UnixPeerTable& t, int32_t owner_pid) {
  uint32_t cur = t.owner_hash[unix_hash_id(static_cast<uint32_t>(owner_pid), 0) & UnixPeerTable::kOwnerHashMask];
  while (cur) {
    if (t.owners[cur - 1].owner_pid == owner_pid) return cur;
    cur = t.owners[cur - 1].hash_next;
  }
  return 0;
}

uint32_t unix_get_or_alloc_owner_locked(UnixPeerTable& t, int32_t owner_pid, bool* created) {
  *created = false;
  if (uint32_t idx = unix_find_owner_locked(t, owner_pid)) return idx;
  uint32_t idx = 0;
  if (t.owner_free_head) {
    idx = t.owner_free_head;
    t.owner_free_head = t.owners[idx - 1].hash_next;
  } else if (t.owner_high_water < UnixPeerTable::kMaxOwners) {
    idx = ++t.owner_high_water;
  }
  if (!idx) return 0;
  auto& o = t.owners[idx - 1];
  o = {};
  o.owner_pid = owner_pid;
  uint32_t& hb = t.owner_hash[unix_hash_id(static_cast<uint32_t>(owner_pid), 0) & UnixPeerTable::kOwnerHashMask];
  o.hash_next = hb;
  hb = idx;
  ++t.owner_count;
  *created = true;
  return idx;
}

void unix_free_owner_locked(UnixPeerTable& t, uint32_t idx) {
  auto& o = t.owners[idx - 1];
  uint32_t* hp = &t.owner_hash[unix_hash_id(static_cast<uint32_t>(o.owner_pid), 0) & UnixPeerTable::kOwnerHashMask];
  while (*hp) {
    if (*hp == idx) { *hp = o.hash_next; break; }
    hp = &t.owners[*hp - 1].hash_next;
  }
  o = {};
  o.hash_next = t.owner_free_head;
  t.owner_free_head = idx;
  if (t.owner_count) --t.owner_count;
}

uint32_t unix_find_refnode_locked(UnixPeerTable& t, int32_t owner_pid, uint32_t is_bound,
                                  uint32_t target_idx, uint64_t target_seq) {
  uint32_t cur = t.ref_hash[unix_hash_ref(owner_pid, is_bound, target_idx, target_seq) & UnixPeerTable::kRefHashMask];
  while (cur) {
    auto& rn = t.ref_nodes[cur - 1];
    if (rn.target_seq == target_seq && rn.owner_pid == owner_pid &&
        rn.target_idx == target_idx && rn.is_bound == is_bound)
      return cur;
    cur = rn.hash_next;
  }
  return 0;
}

void unix_remove_refnode_hash_locked(UnixPeerTable& t, uint32_t idx) {
  auto& rn = t.ref_nodes[idx - 1];
  uint32_t* hp = &t.ref_hash[unix_hash_ref(rn.owner_pid, rn.is_bound, rn.target_idx, rn.target_seq) & UnixPeerTable::kRefHashMask];
  while (*hp) {
    if (*hp == idx) { *hp = rn.hash_next; break; }
    hp = &t.ref_nodes[*hp - 1].hash_next;
  }
  rn.hash_next = 0;
}

void unix_free_refnode_slot_locked(UnixPeerTable& t, uint32_t idx) {
  auto& rn = t.ref_nodes[idx - 1];
  rn = {};
  rn.proc_next = t.ref_free_head;
  t.ref_free_head = idx;
  if (t.ref_count) --t.ref_count;
}

bool unix_add_owner_ref_locked(UnixPeerTable& t, int32_t owner_pid, bool is_bound,
                               uint32_t target_idx, uint64_t target_seq) {
  if (owner_pid == 0 || !target_idx || !target_seq) return false;
  const uint32_t bflag = is_bound ? 1u : 0u;
  if (is_bound) {
    if (t.bound[target_idx - 1].seq != target_seq) return false;
  } else {
    if (t.conn[target_idx - 1].seq != target_seq) return false;
  }
  if (uint32_t rn_idx = unix_find_refnode_locked(t, owner_pid, bflag, target_idx, target_seq)) {
    ++t.ref_nodes[rn_idx - 1].refs;
    if (is_bound) ++t.bound[target_idx - 1].refs;
    else ++t.conn[target_idx - 1].refs;
    return true;
  }
  bool owner_created = false;
  uint32_t oidx = unix_get_or_alloc_owner_locked(t, owner_pid, &owner_created);
  if (!oidx) return false;
  uint32_t rn_idx = 0;
  if (t.ref_free_head) {
    rn_idx = t.ref_free_head;
    t.ref_free_head = t.ref_nodes[rn_idx - 1].proc_next;
  } else if (t.ref_high_water < UnixPeerTable::kMaxRefNodes) {
    rn_idx = ++t.ref_high_water;
  }
  if (!rn_idx) {
    if (owner_created) unix_free_owner_locked(t, oidx);
    return false;
  }
  ++t.ref_count;
  auto& rn = t.ref_nodes[rn_idx - 1];
  rn = {};
  rn.target_seq = target_seq;
  rn.owner_pid = owner_pid;
  rn.target_idx = target_idx;
  rn.refs = 1;
  rn.is_bound = bflag;
  auto& o = t.owners[oidx - 1];
  rn.proc_next = o.head;
  if (o.head) t.ref_nodes[o.head - 1].proc_prev = rn_idx;
  o.head = rn_idx;
  uint32_t& hb = t.ref_hash[unix_hash_ref(owner_pid, bflag, target_idx, target_seq) & UnixPeerTable::kRefHashMask];
  rn.hash_next = hb;
  hb = rn_idx;
  if (is_bound) ++t.bound[target_idx - 1].refs;
  else ++t.conn[target_idx - 1].refs;
  return true;
}

void unix_free_bound_locked(UnixPeerTable& t, uint32_t idx) {
  auto& b = t.bound[idx - 1];
  const uint32_t q = b.queued_head;
  b.queued_head = 0;
  uint32_t pidx = b.pending_head;
  b.pending_head = 0;
  b.pending_tail = 0;
  while (pidx) {
    auto& p = t.pending[pidx - 1];
    uint32_t next = p.next;
    if (p.cli_conn_idx && p.cli_conn_seq) {
      auto& cli = t.conn[p.cli_conn_idx - 1];
      if (cli.seq == p.cli_conn_seq && cli.pending_idx == pidx && cli.pending_seq == p.seq) {
        cli.pending_idx = 0;
        cli.pending_seq = 0;
      }
    }
    unix_free_pending_locked(t, pidx);
    pidx = next;
  }
  unix_hash_remove_bound_locked(t, idx);
  unix_return_bound_slot_locked(t, idx);
  if (q) unix_drain_inflight_list_locked(t, q);
}

void unix_free_conn_locked(UnixPeerTable& t, uint32_t idx) {
  auto& c = t.conn[idx - 1];
  const uint32_t q = c.queued_head;
  c.queued_head = 0;
  if (c.peer_idx && c.peer_conn_seq) {
    auto& peer = t.conn[c.peer_idx - 1];
    if (peer.seq == c.peer_conn_seq) {
      peer.peer_closed = 1;
      peer.peer_idx = 0;
      peer.peer_conn_seq = 0;
      peer.peer_dev = 0;
      peer.peer_ino = 0;
    }
  }
  if (c.pending_idx && c.pending_seq) {
    auto& p = t.pending[c.pending_idx - 1];
    if (p.seq == c.pending_seq) {
      p.cli_closed = 1;
      p.cli_shut_rdwr |= c.self_shut_rdwr;
      p.cli_conn_idx = 0;
      p.cli_conn_seq = 0;
    }
  }
  unix_hash_remove_conn_locked(t, idx);
  unix_return_conn_slot_locked(t, idx);
  if (q) unix_drain_inflight_list_locked(t, q);
}

void unix_dec_target_refs_locked(UnixPeerTable& t, bool is_bound, uint32_t target_idx,
                                 uint64_t target_seq, uint32_t amount) {
  if (!target_idx || !target_seq || !amount) return;
  if (is_bound) {
    auto& b = t.bound[target_idx - 1];
    if (b.seq != target_seq) return;
    b.refs = (b.refs > amount) ? (b.refs - amount) : 0;
    if (b.refs == 0) {
      b.closed = 1;
      unix_free_bound_locked(t, target_idx);
    }
    return;
  }
  auto& c = t.conn[target_idx - 1];
  if (c.seq != target_seq) return;
  c.refs = (c.refs > amount) ? (c.refs - amount) : 0;
  if (c.refs == 0) unix_free_conn_locked(t, target_idx);
}

void unix_dec_owner_ref_locked(UnixPeerTable& t, int32_t owner_pid, bool is_bound,
                               uint32_t target_idx, uint64_t target_seq) {
  if (owner_pid == 0 || !target_idx || !target_seq) return;
  const uint32_t bflag = is_bound ? 1u : 0u;
  uint32_t rn_idx = unix_find_refnode_locked(t, owner_pid, bflag, target_idx, target_seq);
  if (!rn_idx) return;
  auto& rn = t.ref_nodes[rn_idx - 1];
  if (rn.refs > 1) {
    --rn.refs;
  } else {
    uint32_t oidx = unix_find_owner_locked(t, owner_pid);
    if (oidx) {
      auto& o = t.owners[oidx - 1];
      if (rn.proc_prev) t.ref_nodes[rn.proc_prev - 1].proc_next = rn.proc_next;
      else o.head = rn.proc_next;
      if (rn.proc_next) t.ref_nodes[rn.proc_next - 1].proc_prev = rn.proc_prev;
      if (!o.head) unix_free_owner_locked(t, oidx);
    }
    unix_remove_refnode_hash_locked(t, rn_idx);
    unix_free_refnode_slot_locked(t, rn_idx);
  }
  unix_dec_target_refs_locked(t, is_bound, target_idx, target_seq, 1);
}

struct InFlightToken {
  uint32_t idx = 0;
  uint64_t seq = 0;
};

uint32_t* unix_target_inflight_head_locked(UnixPeerTable& t, bool is_bound, uint32_t idx,
                                           uint64_t seq) {
  if (!idx || !seq) return nullptr;
  if (is_bound) {
    if (idx > UnixPeerTable::kMaxBound) return nullptr;
    auto& b = t.bound[idx - 1];
    return b.seq == seq ? &b.in_flight_head : nullptr;
  }
  if (idx > UnixPeerTable::kMaxConn) return nullptr;
  auto& c = t.conn[idx - 1];
  return c.seq == seq ? &c.in_flight_head : nullptr;
}

uint32_t* unix_carrier_queued_head_locked(UnixPeerTable& t, uint8_t kind, uint32_t idx,
                                          uint64_t seq) {
  if (!idx || !seq) return nullptr;
  if (kind == UnixPeerTable::kCarrierConn) {
    if (idx > UnixPeerTable::kMaxConn) return nullptr;
    auto& c = t.conn[idx - 1];
    return c.seq == seq ? &c.queued_head : nullptr;
  }
  if (kind == UnixPeerTable::kCarrierBound) {
    if (idx > UnixPeerTable::kMaxBound) return nullptr;
    auto& b = t.bound[idx - 1];
    return b.seq == seq ? &b.queued_head : nullptr;
  }
  if (kind == UnixPeerTable::kCarrierPending) {
    if (idx > UnixPeerTable::kMaxPending) return nullptr;
    auto& p = t.pending[idx - 1];
    return p.seq == seq ? &p.queued_head : nullptr;
  }
  return nullptr;
}

InFlightToken unix_attach_inflight_ref_locked(UnixPeerTable& t, bool is_bound, uint32_t target_idx,
                                              uint64_t target_seq, uint8_t carrier_kind,
                                              uint32_t carrier_idx, uint64_t carrier_seq) {
  uint32_t* thead = unix_target_inflight_head_locked(t, is_bound, target_idx, target_seq);
  uint32_t* chead = unix_carrier_queued_head_locked(t, carrier_kind, carrier_idx, carrier_seq);
  if (!thead || !chead) return {};
  uint32_t nidx = 0;
  if (t.inflight_free_head) {
    nidx = t.inflight_free_head;
    t.inflight_free_head = t.inflight_nodes[nidx - 1].target_next;
  } else if (t.inflight_high_water < UnixPeerTable::kMaxInFlightRefs) {
    nidx = ++t.inflight_high_water;
  }
  if (!nidx) return {};
  const uint64_t nseq = ++t.next_seq;
  auto& n = t.inflight_nodes[nidx - 1];
  n = {};
  n.seq = nseq;
  n.target_seq = target_seq;
  n.carrier_seq = carrier_seq;
  n.target_idx = target_idx;
  n.carrier_idx = carrier_idx;
  n.target_next = *thead;
  if (*thead) t.inflight_nodes[*thead - 1].target_prev = nidx;
  *thead = nidx;
  n.carrier_next = *chead;
  if (*chead) t.inflight_nodes[*chead - 1].carrier_prev = nidx;
  *chead = nidx;
  n.is_bound = is_bound ? 1 : 0;
  n.carrier_kind = carrier_kind;
  ++t.inflight_count;
  if (is_bound) {
    ++t.bound[target_idx - 1].in_flight_refs;
    ++t.bound[target_idx - 1].refs;
  } else {
    ++t.conn[target_idx - 1].in_flight_refs;
    ++t.conn[target_idx - 1].refs;
  }
  t.in_flight_rights_count.fetch_add(1, std::memory_order_release);
  return {nidx, nseq};
}

void unix_detach_inflight_node_locked(UnixPeerTable& t, uint32_t nidx, uint64_t nseq) {
  if (!nidx || nidx > UnixPeerTable::kMaxInFlightRefs || !nseq) return;
  auto& n = t.inflight_nodes[nidx - 1];
  if (n.seq != nseq) return;
  const bool is_bound = (n.is_bound != 0);
  const uint32_t target_idx = n.target_idx;
  const uint64_t target_seq = n.target_seq;
  const uint32_t target_prev = n.target_prev;
  const uint32_t target_next = n.target_next;
  const uint8_t carrier_kind = n.carrier_kind;
  const uint32_t carrier_idx = n.carrier_idx;
  const uint64_t carrier_seq = n.carrier_seq;
  const uint32_t carrier_prev = n.carrier_prev;
  const uint32_t carrier_next = n.carrier_next;

  if (uint32_t* thead = unix_target_inflight_head_locked(t, is_bound, target_idx, target_seq)) {
    if (target_prev) t.inflight_nodes[target_prev - 1].target_next = target_next;
    else if (*thead == nidx) *thead = target_next;
    if (target_next) t.inflight_nodes[target_next - 1].target_prev = target_prev;
  }
  if (carrier_kind != UnixPeerTable::kCarrierDetached) {
    if (uint32_t* chead = unix_carrier_queued_head_locked(t, carrier_kind, carrier_idx, carrier_seq)) {
      if (carrier_prev) t.inflight_nodes[carrier_prev - 1].carrier_next = carrier_next;
      else if (*chead == nidx) *chead = carrier_next;
      if (carrier_next) t.inflight_nodes[carrier_next - 1].carrier_prev = carrier_prev;
    }
  }
  n = {};
  n.target_next = t.inflight_free_head;
  t.inflight_free_head = nidx;
  if (t.inflight_count) --t.inflight_count;

  bool dec = false;
  if (is_bound) {
    auto& b = t.bound[target_idx - 1];
    if (b.seq == target_seq && b.in_flight_refs) {
      --b.in_flight_refs;
      dec = true;
    }
  } else {
    auto& c = t.conn[target_idx - 1];
    if (c.seq == target_seq && c.in_flight_refs) {
      --c.in_flight_refs;
      dec = true;
    }
  }
  if (dec) {
    t.in_flight_rights_count.fetch_sub(1, std::memory_order_release);
    unix_dec_target_refs_locked(t, is_bound, target_idx, target_seq, 1);
  }
}

void unix_drain_inflight_list_locked(UnixPeerTable& t, uint32_t head) {
  uint32_t cur = head;
  while (cur) {
    auto& n = t.inflight_nodes[cur - 1];
    const uint32_t next = n.carrier_next;
    const uint64_t nseq = n.seq;
    n.carrier_kind = UnixPeerTable::kCarrierDetached;
    n.carrier_prev = 0;
    n.carrier_next = 0;
    unix_detach_inflight_node_locked(t, cur, nseq);
    cur = next;
  }
}

uint32_t unix_find_inflight_on_list_locked(UnixPeerTable& t, uint32_t head, bool want_bound,
                                           uint64_t dev, uint64_t ino) {
  uint32_t cur = head;
  while (cur) {
    const auto& n = t.inflight_nodes[cur - 1];
    if (n.seq && (n.is_bound != 0) == want_bound) {
      if (want_bound) {
        const auto& b = t.bound[n.target_idx - 1];
        if (b.seq == n.target_seq && b.sock_dev == dev && b.sock_ino == ino && b.refs > 0)
          return cur;
      } else {
        const auto& c = t.conn[n.target_idx - 1];
        if (c.seq == n.target_seq && c.sock_dev == dev && c.sock_ino == ino && c.refs > 0)
          return cur;
      }
    }
    cur = n.carrier_next;
  }
  return 0;
}

uint32_t unix_find_inflight_on_carrier_locked(UnixPeerTable& t, uint32_t cidx, uint64_t cseq,
                                              uint32_t bidx, uint64_t bseq, bool want_bound,
                                              uint64_t dev, uint64_t ino) {
  if (cidx && cseq && cidx <= UnixPeerTable::kMaxConn && t.conn[cidx - 1].seq == cseq) {
    if (uint32_t hit = unix_find_inflight_on_list_locked(
            t, t.conn[cidx - 1].queued_head, want_bound, dev, ino))
      return hit;
  }
  if (bidx && bseq && bidx <= UnixPeerTable::kMaxBound && t.bound[bidx - 1].seq == bseq) {
    if (uint32_t hit = unix_find_inflight_on_list_locked(
            t, t.bound[bidx - 1].queued_head, want_bound, dev, ino))
      return hit;
  }
  return 0;
}

void unix_peer_release_raw_fd(int fd, int carrier_fd) {
  auto* tbl = unix_peers();
  uint64_t dev = 0, ino = 0;
  if (!tbl || carrier_fd < 0 || !sock_id(fd, &dev, &ino)) return;
  auto cm = socket_meta(carrier_fd, false);
  if (!cm) return;
  const uint32_t ccidx = cm->unix_conn_idx.load(std::memory_order_relaxed);
  const uint64_t ccseq = cm->unix_conn_seq.load(std::memory_order_acquire);
  const uint32_t cbidx = cm->unix_bound_idx.load(std::memory_order_relaxed);
  const uint64_t cbseq = cm->unix_bound_seq.load(std::memory_order_acquire);
  if (!ccseq && !cbseq) return;
  shm::Hold hold(tbl->lock);
  if (uint32_t nidx = unix_find_inflight_on_carrier_locked(*tbl, ccidx, ccseq, cbidx, cbseq, true,
                                                           dev, ino)) {
    const uint64_t nseq = tbl->inflight_nodes[nidx - 1].seq;
    unix_detach_inflight_node_locked(*tbl, nidx, nseq);
  }
  if (uint32_t nidx = unix_find_inflight_on_carrier_locked(*tbl, ccidx, ccseq, cbidx, cbseq, false,
                                                           dev, ino)) {
    const uint64_t nseq = tbl->inflight_nodes[nidx - 1].seq;
    unix_detach_inflight_node_locked(*tbl, nidx, nseq);
  }
}

void unix_peer_adopt_received(int fd, bool take_new_ref, int carrier_fd = -1,
                              const NetFdRef* exact_ref = nullptr) {
  if (fd < 0 || fd >= kInertBits) {
    if (!take_new_ref && !exact_ref) unix_peer_release_raw_fd(fd, carrier_fd);
    return;
  }
  auto* tbl = unix_peers();
  uint64_t dev = 0, ino = 0;
  if (!tbl || !sock_id(fd, &dev, &ino)) {
    meta_install_fresh(fd, false);
    return;
  }
  const int32_t owner_pid = proc::self_pid();
  std::lock_guard<std::mutex> meta_hold(g_meta_lock);
  uint32_t ccidx = 0, cbidx = 0;
  uint64_t ccseq = 0, cbseq = 0;
  if (!exact_ref && carrier_fd >= 0 && static_cast<size_t>(carrier_fd) < g_fd_meta.size() &&
      g_fd_meta[carrier_fd]) {
    const auto& cm = *g_fd_meta[carrier_fd];
    ccidx = cm.unix_conn_idx.load(std::memory_order_relaxed);
    ccseq = cm.unix_conn_seq.load(std::memory_order_acquire);
    cbidx = cm.unix_bound_idx.load(std::memory_order_relaxed);
    cbseq = cm.unix_bound_seq.load(std::memory_order_acquire);
  }
  if (static_cast<size_t>(fd) < g_fd_meta.size()) g_fd_meta[fd].reset();
  set_unix_carrier(fd, false);
  if (exact_ref) {
    if ((!exact_ref->bound_seq && !exact_ref->conn_seq) ||
        dev != exact_ref->dev || ino != exact_ref->ino)
      return;
  } else if (!ccseq && !cbseq) {
    return;
  }
  uint32_t bidx = 0, cidx = 0;
  uint64_t bseq = 0, cseq = 0;
  {
    shm::Hold hold(tbl->lock);
    if (exact_ref) {
      if (exact_ref->bound_idx && exact_ref->bound_idx <= UnixPeerTable::kMaxBound &&
          exact_ref->bound_seq) {
        const auto& b = tbl->bound[exact_ref->bound_idx - 1];
        if (b.seq == exact_ref->bound_seq && b.sock_dev == dev && b.sock_ino == ino &&
            b.refs > 0 &&
            unix_add_owner_ref_locked(*tbl, owner_pid, true, exact_ref->bound_idx, b.seq)) {
          bidx = exact_ref->bound_idx;
          bseq = b.seq;
        }
      }
      if (exact_ref->conn_idx && exact_ref->conn_idx <= UnixPeerTable::kMaxConn &&
          exact_ref->conn_seq) {
        const auto& c = tbl->conn[exact_ref->conn_idx - 1];
        if (c.seq == exact_ref->conn_seq && c.sock_dev == dev && c.sock_ino == ino &&
            c.refs > 0 &&
            unix_add_owner_ref_locked(*tbl, owner_pid, false, exact_ref->conn_idx, c.seq)) {
          cidx = exact_ref->conn_idx;
          cseq = c.seq;
        }
      }
    } else {
      if (uint32_t nidx = unix_find_inflight_on_carrier_locked(*tbl, ccidx, ccseq, cbidx, cbseq,
                                                               true, dev, ino)) {
        const auto& n = tbl->inflight_nodes[nidx - 1];
        const uint64_t nseq = n.seq;
        const uint32_t tidx = n.target_idx;
        const uint64_t tseq = n.target_seq;
        if (unix_add_owner_ref_locked(*tbl, owner_pid, true, tidx, tseq)) {
          bidx = tidx;
          bseq = tseq;
        }
        if (!take_new_ref) unix_detach_inflight_node_locked(*tbl, nidx, nseq);
      }
      if (uint32_t nidx = unix_find_inflight_on_carrier_locked(*tbl, ccidx, ccseq, cbidx, cbseq,
                                                               false, dev, ino)) {
        const auto& n = tbl->inflight_nodes[nidx - 1];
        const uint64_t nseq = n.seq;
        const uint32_t tidx = n.target_idx;
        const uint64_t tseq = n.target_seq;
        if (unix_add_owner_ref_locked(*tbl, owner_pid, false, tidx, tseq)) {
          cidx = tidx;
          cseq = tseq;
        }
        if (!take_new_ref) unix_detach_inflight_node_locked(*tbl, nidx, nseq);
      }
    }
  }
  if (!bseq && !cseq) return;
  if (auto m = socket_meta_locked(fd, true)) {
    meta_cache_unix_id(*m, dev, ino);
    if (bseq) {
      m->unix_bound_idx.store(bidx, std::memory_order_relaxed);
      m->unix_bound_seq.store(bseq, std::memory_order_release);
    }
    if (cseq) {
      m->unix_conn_idx.store(cidx, std::memory_order_relaxed);
      m->unix_conn_seq.store(cseq, std::memory_order_release);
    }
    set_unix_carrier(fd, true);
  }
}

void unix_peer_clear_conn(int fd) {
  auto m = socket_meta(fd, false);
  if (!m) return;
  const uint32_t cidx = m->unix_conn_idx.load(std::memory_order_relaxed);
  const uint64_t cseq = m->unix_conn_seq.load(std::memory_order_acquire);
  if (!cidx || !cseq) return;
  auto* tbl = unix_peers();
  if (!tbl) return;
  shm::Hold hold(tbl->lock);
  auto& c = tbl->conn[cidx - 1];
  if (c.seq != cseq) return;
  // Clear peer fields in place, keeping c.seq and c.refs intact for any sibling fds.
  c.peer_dev = 0;
  c.peer_ino = 0;
  c.peer_bound_seq = 0;
  c.peer_idx = 0;
  c.peer_conn_seq = 0;
  c.peer_host_pid = 0;
  c.has_xucred = 0;
  c.has_dgram_peer = 0;
  c.peer_is_guest = 0;
  c.peer_closed = 1;
}

void unix_peer_note_socketpair(int fd0, int fd1, int stype) {
  auto* tbl = unix_peers();
  uint64_t d0 = 0, i0 = 0, d1 = 0, i1 = 0;
  if (!tbl || !sock_id(fd0, &d0, &i0) || !sock_id(fd1, &d1, &i1)) return;
  if (fd0 < 0 || fd0 >= kInertBits || fd1 < 0 || fd1 >= kInertBits) return;
  const DarwinXucred xu = make_darwin_xucred(proc::cred());
  const int32_t hpid = getpid();
  const int32_t owner_pid = proc::self_pid();
  const uint8_t is_stream = (stype == SOCK_STREAM) ? 1 : 0;
  std::lock_guard<std::mutex> meta_hold(g_meta_lock);
  auto m0 = socket_meta_locked(fd0, true);
  auto m1 = socket_meta_locked(fd1, true);
  if (!m0 || !m1) return;
  shm::Hold hold(tbl->lock);
  unix_unhash_stale_conn_locked(*tbl, d0, i0);
  unix_unhash_stale_conn_locked(*tbl, d1, i1);
  uint32_t idx0 = unix_alloc_conn_locked(*tbl);
  uint32_t idx1 = idx0 ? unix_alloc_conn_locked(*tbl) : 0;
  if (!idx0 || !idx1) {
    if (idx0) unix_return_conn_slot_locked(*tbl, idx0);
    return;
  }
  const uint64_t seq0 = ++tbl->next_seq;
  const uint64_t seq1 = ++tbl->next_seq;
  auto fill = [&](uint32_t idx, uint64_t seq, uint64_t sd, uint64_t si,
                  uint32_t pidx, uint64_t pseq, uint64_t pd, uint64_t pi) {
    auto& c = tbl->conn[idx - 1];
    c.seq = seq;
    c.sock_dev = sd;
    c.sock_ino = si;
    c.peer_dev = pd;
    c.peer_ino = pi;
    c.peer_idx = pidx;
    c.peer_conn_seq = pseq;
    c.peer_host_pid = hpid;
    c.has_xucred = is_stream;
    c.peer_is_guest = 1;
    if (is_stream) c.xucred = xu;
    unix_hash_insert_conn_locked(*tbl, idx);
  };
  fill(idx0, seq0, d0, i0, idx1, seq1, d1, i1);
  fill(idx1, seq1, d1, i1, idx0, seq0, d0, i0);
  if (!unix_add_owner_ref_locked(*tbl, owner_pid, false, idx0, seq0)) {
    unix_hash_remove_conn_locked(*tbl, idx0);
    unix_hash_remove_conn_locked(*tbl, idx1);
    unix_return_conn_slot_locked(*tbl, idx0);
    unix_return_conn_slot_locked(*tbl, idx1);
    return;
  }
  if (!unix_add_owner_ref_locked(*tbl, owner_pid, false, idx1, seq1)) {
    unix_dec_owner_ref_locked(*tbl, owner_pid, false, idx0, seq0);
    unix_hash_remove_conn_locked(*tbl, idx1);
    unix_return_conn_slot_locked(*tbl, idx1);
    return;
  }
  meta_cache_unix_id(*m0, d0, i0);
  m0->unix_conn_idx.store(idx0, std::memory_order_relaxed);
  m0->unix_conn_seq.store(seq0, std::memory_order_release);
  set_unix_carrier(fd0, true);
  meta_cache_unix_id(*m1, d1, i1);
  m1->unix_conn_idx.store(idx1, std::memory_order_relaxed);
  m1->unix_conn_seq.store(seq1, std::memory_order_release);
  set_unix_carrier(fd1, true);
}

void unix_peer_note_bind(int fd, const Address& addr) {
  auto* tbl = unix_peers();
  if (!tbl || fd < 0 || fd >= kInertBits || is_pf_system_fd(fd) || net_route_fd(fd) ||
      lo_bound_port(fd) >= 0)
    return;
  uint64_t sdev = 0, sino = 0, pdev = 0, pino = 0;
  if (!sock_id(fd, &sdev, &sino) || !unix_path_id(addr, &pdev, &pino)) return;
  int stype = 0;
  socklen_t slen = sizeof stype;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) < 0) return;
  const DarwinXucred xu = make_darwin_xucred(proc::cred());
  const int32_t hpid = getpid();
  const int32_t owner_pid = proc::self_pid();
  std::lock_guard<std::mutex> meta_hold(g_meta_lock);
  auto m = socket_meta_locked(fd, true);
  if (!m) return;
  const uint32_t cur_bidx = m->unix_bound_idx.load(std::memory_order_relaxed);
  const uint64_t cur_bseq = m->unix_bound_seq.load(std::memory_order_acquire);
  shm::Hold hold(tbl->lock);
  if (cur_bidx && cur_bseq && tbl->bound[cur_bidx - 1].seq == cur_bseq) {
    auto& b = tbl->bound[cur_bidx - 1];
    unix_hash_remove_bound_locked(*tbl, cur_bidx);
    b.path_dev = pdev;
    b.path_ino = pino;
    b.host_pid = hpid;
    b.is_dgram = (stype == SOCK_DGRAM) ? 1 : 0;
    b.closed = 0;
    b.xucred = xu;
    unix_hash_insert_bound_locked(*tbl, cur_bidx);
    return;
  }
  unix_unhash_stale_bound_locked(*tbl, sdev, sino);
  uint32_t idx = unix_alloc_bound_locked(*tbl);
  if (!idx) return;
  const uint64_t bseq = ++tbl->next_seq;
  auto& b = tbl->bound[idx - 1];
  b.seq = bseq;
  b.path_dev = pdev;
  b.path_ino = pino;
  b.sock_dev = sdev;
  b.sock_ino = sino;
  b.host_pid = hpid;
  b.is_dgram = (stype == SOCK_DGRAM) ? 1 : 0;
  b.closed = 0;
  b.xucred = xu;
  unix_hash_insert_bound_locked(*tbl, idx);
  if (!unix_add_owner_ref_locked(*tbl, owner_pid, true, idx, bseq)) {
    unix_hash_remove_bound_locked(*tbl, idx);
    unix_return_bound_slot_locked(*tbl, idx);
    return;
  }
  meta_cache_unix_id(*m, sdev, sino);
  m->unix_bound_idx.store(idx, std::memory_order_relaxed);
  m->unix_bound_seq.store(bseq, std::memory_order_release);
  set_unix_carrier(fd, true);
}

// XNU unp_listen() snapshots the listener's credentials at listen() time.
void unix_peer_note_listen(int fd) {
  auto m = socket_meta(fd, false);
  if (!m) return;
  const uint32_t bidx = m->unix_bound_idx.load(std::memory_order_relaxed);
  const uint64_t bseq = m->unix_bound_seq.load(std::memory_order_acquire);
  if (!bidx || !bseq) return;
  auto* tbl = unix_peers();
  if (!tbl) return;
  const DarwinXucred xu = make_darwin_xucred(proc::cred());
  shm::Hold hold(tbl->lock);
  auto& b = tbl->bound[bidx - 1];
  if (b.seq == bseq) b.xucred = xu;
}

struct StreamTarget {
  uint64_t path_dev = 0;
  uint64_t path_ino = 0;
  uint64_t bound_seq = 0;
  uint32_t bound_idx = 0;
  int32_t host_pid = 0;
  DarwinXucred xucred{};
};

StreamTarget unix_peer_lookup_stream_target(int fd, const Address& dst) {
  StreamTarget target{};
  auto* tbl = unix_peers();
  if (!tbl) return target;
  if (auto m = socket_meta(fd, false); m && m->unix_conn_seq.load(std::memory_order_acquire))
    return target;
  if (!unix_path_id(dst, &target.path_dev, &target.path_ino)) return target;
  shm::Hold hold(tbl->lock);
  uint32_t idx = unix_find_bound_path_locked(*tbl, target.path_dev, target.path_ino, 0);
  if (!idx) return {};
  const auto& b = tbl->bound[idx - 1];
  target.bound_idx = idx;
  target.bound_seq = b.seq;
  target.host_pid = b.host_pid;
  target.xucred = b.xucred;
  return target;
}

struct PendingStreamTag {
  uint64_t seq = 0;
  uint32_t pending_idx = 0;
  uint64_t srv_bound_seq = 0;
  uint32_t srv_bound_idx = 0;
  uint64_t path_dev = 0;
  uint64_t path_ino = 0;
  uint64_t cli_dev = 0;
  uint64_t cli_ino = 0;
  uint64_t cli_conn_seq = 0;
  uint32_t cli_conn_idx = 0;
  int32_t srv_host_pid = 0;
  bool created_cli_conn = false;
  DarwinXucred srv_xucred{};
};

PendingStreamTag unix_peer_begin_stream_connect(int fd, const StreamTarget& target) {
  PendingStreamTag tag{};
  auto* tbl = unix_peers();
  if (!tbl || !target.bound_seq || fd < 0 || fd >= kInertBits) return tag;
  if (!sock_id(fd, &tag.cli_dev, &tag.cli_ino)) return {};
  const DarwinXucred xu = make_darwin_xucred(proc::cred());
  const int32_t hpid = getpid();
  const int32_t owner_pid = proc::self_pid();
  std::lock_guard<std::mutex> meta_hold(g_meta_lock);
  auto m = socket_meta_locked(fd, true);
  if (!m || m->unix_conn_seq.load(std::memory_order_acquire)) return {};
  shm::Hold hold(tbl->lock);
  auto& srv = tbl->bound[target.bound_idx - 1];
  if (srv.seq != target.bound_seq || srv.closed || srv.is_dgram) return {};
  unix_unhash_stale_conn_locked(*tbl, tag.cli_dev, tag.cli_ino);
  uint32_t cidx = unix_alloc_conn_locked(*tbl);
  if (!cidx) return {};
  uint32_t pidx = unix_alloc_pending_locked(*tbl);
  if (!pidx) {
    unix_return_conn_slot_locked(*tbl, cidx);
    return {};
  }
  const uint64_t cseq = ++tbl->next_seq;
  const uint64_t pseq = ++tbl->next_seq;
  auto& cli = tbl->conn[cidx - 1];
  cli.seq = cseq;
  cli.sock_dev = tag.cli_dev;
  cli.sock_ino = tag.cli_ino;
  cli.pending_idx = pidx;
  cli.pending_seq = pseq;
  unix_hash_insert_conn_locked(*tbl, cidx);
  if (!unix_add_owner_ref_locked(*tbl, owner_pid, false, cidx, cseq)) {
    unix_hash_remove_conn_locked(*tbl, cidx);
    unix_return_conn_slot_locked(*tbl, cidx);
    unix_free_pending_locked(*tbl, pidx);
    return {};
  }

  auto& p = tbl->pending[pidx - 1];
  p.seq = pseq;
  p.srv_bound_seq = srv.seq;
  p.path_dev = target.path_dev;
  p.path_ino = target.path_ino;
  p.cli_dev = tag.cli_dev;
  p.cli_ino = tag.cli_ino;
  p.cli_conn_idx = cidx;
  p.cli_conn_seq = cseq;
  p.host_pid = hpid;
  p.xucred = xu;
  unix_pending_push_tail_locked(*tbl, srv, pidx);

  tag.seq = pseq;
  tag.pending_idx = pidx;
  tag.srv_bound_seq = srv.seq;
  tag.srv_bound_idx = target.bound_idx;
  tag.path_dev = target.path_dev;
  tag.path_ino = target.path_ino;
  tag.cli_conn_idx = cidx;
  tag.cli_conn_seq = cseq;
  tag.srv_host_pid = srv.host_pid;
  tag.srv_xucred = srv.xucred;
  tag.created_cli_conn = true;

  meta_cache_unix_id(*m, tag.cli_dev, tag.cli_ino);
  m->unix_conn_idx.store(cidx, std::memory_order_relaxed);
  m->unix_conn_seq.store(cseq, std::memory_order_release);
  set_unix_carrier(fd, true);
  return tag;
}

void unix_peer_finish_stream_connect(int fd, const Address& dst, const PendingStreamTag& tag,
                                     bool ok) {
  auto* tbl = unix_peers();
  if (!tbl || !tag.seq) return;
  const int32_t owner_pid = proc::self_pid();
  uint64_t after_pdev = 0, after_pino = 0;
  const bool after_ok = ok && unix_path_id(dst, &after_pdev, &after_pino);
  std::lock_guard<std::mutex> meta_hold(g_meta_lock);
  shm::Hold hold(tbl->lock);
  auto& cli = tbl->conn[tag.cli_conn_idx - 1];
  const bool cli_live = (cli.seq == tag.cli_conn_seq);
  bool clear_meta = false;
  auto rollback_pending_and_cli = [&](bool unlink_peer) {
    auto& p = tbl->pending[tag.pending_idx - 1];
    if (p.seq == tag.seq) {
      auto& srv = tbl->bound[tag.srv_bound_idx - 1];
      if (srv.seq == tag.srv_bound_seq) unix_pending_unlink_locked(*tbl, srv, tag.pending_idx);
      unix_free_pending_locked(*tbl, tag.pending_idx);
    }
    if (cli_live) {
      if (cli.pending_idx == tag.pending_idx && cli.pending_seq == tag.seq) {
        cli.pending_idx = 0;
        cli.pending_seq = 0;
      }
      if (unlink_peer && cli.peer_idx && cli.peer_conn_seq) {
        auto& acc = tbl->conn[cli.peer_idx - 1];
        if (acc.seq == cli.peer_conn_seq) {
          acc.peer_idx = 0;
          acc.peer_conn_seq = 0;
          acc.peer_dev = 0;
          acc.peer_ino = 0;
          acc.peer_host_pid = 0;
          acc.has_xucred = 0;
          acc.peer_is_guest = 0;
          acc.peer_closed = 0;
        }
        cli.peer_idx = 0;
        cli.peer_conn_seq = 0;
        cli.peer_dev = 0;
        cli.peer_ino = 0;
      }
      cli.has_xucred = 0;
      cli.peer_is_guest = 0;
      cli.peer_host_pid = 0;
      if (tag.created_cli_conn && !cli.peer_idx && cli.refs == 1) {
        unix_dec_owner_ref_locked(*tbl, owner_pid, false, tag.cli_conn_idx, tag.cli_conn_seq);
        clear_meta = true;
      }
    }
  };
  if (!ok) {
    rollback_pending_and_cli(false);
  } else {
    const bool accepted = cli_live &&
                          ((cli.peer_idx && cli.peer_conn_seq) || cli.peer_closed);
    if (accepted) {
      // accept() already matched this pending record and linked the endpoints;
      // preserve saved credentials and links even if the listener subsequently
      // closed or its pathname was unlinked/replaced.
      if (!cli.has_xucred && cli.peer_idx && cli.peer_conn_seq) {
        cli.peer_host_pid = tag.srv_host_pid;
        cli.has_xucred = 1;
        cli.peer_is_guest = 1;
        cli.xucred = tag.srv_xucred;
      }
    } else {
      uint32_t abidx = after_ok ? unix_find_bound_path_locked(*tbl, after_pdev, after_pino, 0) : 0;
      const bool matched = after_ok && after_pdev == tag.path_dev && after_pino == tag.path_ino &&
                           abidx && tbl->bound[abidx - 1].seq == tag.srv_bound_seq;
      if (!matched) {
        rollback_pending_and_cli(true);
      } else if (cli_live && !cli.has_xucred) {
        cli.peer_host_pid = tag.srv_host_pid;
        cli.has_xucred = 1;
        cli.peer_is_guest = 1;
        cli.xucred = tag.srv_xucred;
      }
    }
  }
  if (clear_meta) {
    if (auto m = socket_meta_locked(fd, false)) {
      uint64_t expect = tag.cli_conn_seq;
      if (m->unix_conn_seq.compare_exchange_strong(expect, 0, std::memory_order_acq_rel))
        m->unix_conn_idx.store(0, std::memory_order_relaxed);
    }
  }
}

struct DgramConnectGuard {
  shm::Lock* lock = nullptr;
  explicit DgramConnectGuard(int fd) {
    if (fd < 0) return;
    auto* tbl = unix_peers();
    uint64_t dev = 0, ino = 0;
    if (!tbl || !sock_id(fd, &dev, &ino)) return;
    lock = &tbl->dgram_connect_locks[unix_hash_id(dev, ino) &
                                     (UnixPeerTable::kDgramConnectLocks - 1)];
    lock->lock();
  }
  ~DgramConnectGuard() {
    if (lock) lock->unlock();
  }
  DgramConnectGuard(const DgramConnectGuard&) = delete;
  DgramConnectGuard& operator=(const DgramConnectGuard&) = delete;
};

void unix_peer_disconnect_dgram_host_locked(int fd) {
  sockaddr unspec{};
  unspec.sa_family = AF_UNSPEC;
  (void)connect(fd, &unspec, sizeof unspec);
  unix_peer_clear_conn(fd);
}

void unix_peer_disconnect_dgram_host(int fd) {
  DgramConnectGuard guard(fd);
  unix_peer_disconnect_dgram_host_locked(fd);
}

struct DgramBefore {
  bool ok = false;
  uint64_t path_dev = 0;
  uint64_t path_ino = 0;
  uint64_t bound_seq = 0;
  uint64_t srv_dev = 0;
  uint64_t srv_ino = 0;
  int32_t srv_host_pid = 0;
};

DgramBefore unix_peer_begin_dgram_connect(const Address& dst) {
  DgramBefore before{};
  auto* tbl = unix_peers();
  if (!tbl) return before;
  if (!unix_path_id(dst, &before.path_dev, &before.path_ino)) return {};
  shm::Hold hold(tbl->lock);
  uint32_t idx = unix_find_bound_path_locked(*tbl, before.path_dev, before.path_ino, 1);
  if (!idx) return {};
  const auto& b = tbl->bound[idx - 1];
  before.ok = true;
  before.bound_seq = b.seq;
  before.srv_dev = b.sock_dev;
  before.srv_ino = b.sock_ino;
  before.srv_host_pid = b.host_pid;
  return before;
}

void unix_peer_finish_dgram_connect(int fd, const Address& dst, const DgramBefore& before, bool ok) {
  if (!ok) {
    unix_peer_disconnect_dgram_host_locked(fd);
    return;
  }
  auto* tbl = unix_peers();
  uint64_t cdev = 0, cino = 0;
  if (!tbl || fd < 0 || fd >= kInertBits || !sock_id(fd, &cdev, &cino)) return;
  uint64_t after_pdev = 0, after_pino = 0;
  const bool after_ok = unix_path_id(dst, &after_pdev, &after_pino);
  const int32_t owner_pid = proc::self_pid();
  std::lock_guard<std::mutex> meta_hold(g_meta_lock);
  auto m = socket_meta_locked(fd, false);
  const uint32_t existing_idx = m ? m->unix_conn_idx.load(std::memory_order_relaxed) : 0;
  const uint64_t existing_seq = m ? m->unix_conn_seq.load(std::memory_order_acquire) : 0;
  shm::Hold hold(tbl->lock);
  bool matched = before.ok && after_ok && before.path_dev == after_pdev &&
                 before.path_ino == after_pino && before.bound_seq != 0;
  if (matched) {
    uint32_t abidx = unix_find_bound_path_locked(*tbl, after_pdev, after_pino, 1);
    if (!abidx || tbl->bound[abidx - 1].seq != before.bound_seq) matched = false;
  }
  uint32_t cidx = (existing_idx && existing_seq && tbl->conn[existing_idx - 1].seq == existing_seq)
                      ? existing_idx
                      : 0;
  if (!matched) {
    if (cidx) {
      auto& c = tbl->conn[cidx - 1];
      c.peer_dev = 0;
      c.peer_ino = 0;
      c.peer_bound_seq = 0;
      c.peer_idx = 0;
      c.peer_conn_seq = 0;
      c.peer_host_pid = 0;
      c.has_xucred = 0;
      c.has_dgram_peer = 0;
      c.peer_is_guest = 0;
      c.peer_closed = 1;
    }
    return;
  }
  bool created = false;
  if (!cidx) {
    m = socket_meta_locked(fd, true);
    if (!m) return;
    unix_unhash_stale_conn_locked(*tbl, cdev, cino);
    cidx = unix_alloc_conn_locked(*tbl);
    if (!cidx) return;
    auto& c = tbl->conn[cidx - 1];
    const uint64_t new_seq = ++tbl->next_seq;
    c.seq = new_seq;
    c.sock_dev = cdev;
    c.sock_ino = cino;
    unix_hash_insert_conn_locked(*tbl, cidx);
    if (!unix_add_owner_ref_locked(*tbl, owner_pid, false, cidx, new_seq)) {
      unix_hash_remove_conn_locked(*tbl, cidx);
      unix_return_conn_slot_locked(*tbl, cidx);
      return;
    }
    created = true;
  }
  auto& c = tbl->conn[cidx - 1];
  c.peer_dev = before.srv_dev;
  c.peer_ino = before.srv_ino;
  c.peer_bound_seq = before.bound_seq;
  c.peer_idx = 0;
  c.peer_conn_seq = 0;
  c.peer_host_pid = before.srv_host_pid;
  c.has_xucred = 0;
  c.has_dgram_peer = 1;
  c.peer_is_guest = 1;
  c.peer_closed = 0;
  if (created) {
    meta_cache_unix_id(*m, cdev, cino);
    m->unix_conn_idx.store(cidx, std::memory_order_relaxed);
    m->unix_conn_seq.store(c.seq, std::memory_order_release);
    set_unix_carrier(fd, true);
  }
}

void unix_peer_note_accept(int listen_fd, int conn_fd) {
  auto* tbl = unix_peers();
  uint64_t adev = 0, aino = 0;
  if (!tbl || conn_fd < 0 || conn_fd >= kInertBits || !sock_id(conn_fd, &adev, &aino)) return;
  auto lm = socket_meta(listen_fd, false);
  const uint32_t lidx = lm ? lm->unix_bound_idx.load(std::memory_order_relaxed) : 0;
  const uint64_t lbound_seq = lm ? lm->unix_bound_seq.load(std::memory_order_acquire) : 0;
  if (!lidx || !lbound_seq) return;
  ucred upeer{};
  socklen_t ulen = sizeof upeer;
  const int32_t peer_hpid =
      (getsockopt(conn_fd, SOL_SOCKET, SO_PEERCRED, &upeer, &ulen) == 0 && upeer.pid > 0)
          ? upeer.pid
          : 0;
  if (peer_hpid <= 0) return;
  const int32_t owner_pid = proc::self_pid();
  std::lock_guard<std::mutex> meta_hold(g_meta_lock);
  auto m = socket_meta_locked(conn_fd, true);
  if (!m) return;
  shm::Hold hold(tbl->lock);
  auto& listener = tbl->bound[lidx - 1];
  if (listener.seq != lbound_seq) return;
  uint32_t pidx = listener.pending_head;
  while (pidx) {
    if (tbl->pending[pidx - 1].host_pid == peer_hpid) break;
    pidx = tbl->pending[pidx - 1].next;
  }
  if (!pidx) return;
  auto& p = tbl->pending[pidx - 1];
  const uint64_t cli_dev = p.cli_dev;
  const uint64_t cli_ino = p.cli_ino;
  const uint32_t cli_idx = p.cli_conn_idx;
  const uint64_t cli_seq = p.cli_conn_seq;
  const uint8_t cli_closed = p.cli_closed;
  const uint8_t cli_shut = p.cli_shut_rdwr;
  const DarwinXucred cli_xu = p.xucred;
  const uint64_t pseq = p.seq;
  const uint32_t p_queued_head = p.queued_head;
  p.queued_head = 0;
  unix_pending_unlink_locked(*tbl, listener, pidx);
  unix_free_pending_locked(*tbl, pidx);

  bool cli_live = false;
  if (!cli_closed && cli_idx && cli_seq) {
    auto& cli = tbl->conn[cli_idx - 1];
    if (cli.seq == cli_seq) {
      cli_live = true;
      if (cli.pending_idx == pidx && cli.pending_seq == pseq) {
        cli.pending_idx = 0;
        cli.pending_seq = 0;
      }
    }
  }

  unix_unhash_stale_conn_locked(*tbl, adev, aino);
  uint32_t aidx = unix_alloc_conn_locked(*tbl);
  if (!aidx) {
    if (p_queued_head) unix_drain_inflight_list_locked(*tbl, p_queued_head);
    return;
  }
  const uint64_t acc_seq = ++tbl->next_seq;
  auto& acc = tbl->conn[aidx - 1];
  acc.seq = acc_seq;
  acc.sock_dev = adev;
  acc.sock_ino = aino;
  acc.peer_host_pid = peer_hpid;
  acc.has_xucred = 1;
  acc.peer_is_guest = 1;
  acc.xucred = cli_xu;
  acc.peer_shut_rdwr = cli_shut;
  unix_hash_insert_conn_locked(*tbl, aidx);
  if (!unix_add_owner_ref_locked(*tbl, owner_pid, false, aidx, acc_seq)) {
    unix_hash_remove_conn_locked(*tbl, aidx);
    unix_return_conn_slot_locked(*tbl, aidx);
    if (p_queued_head) unix_drain_inflight_list_locked(*tbl, p_queued_head);
    return;
  }
  if (p_queued_head) {
    uint32_t cur = p_queued_head;
    uint32_t tail = 0;
    while (cur) {
      auto& n = tbl->inflight_nodes[cur - 1];
      n.carrier_kind = UnixPeerTable::kCarrierConn;
      n.carrier_idx = aidx;
      n.carrier_seq = acc_seq;
      tail = cur;
      cur = n.carrier_next;
    }
    if (acc.queued_head) {
      tbl->inflight_nodes[tail - 1].carrier_next = acc.queued_head;
      tbl->inflight_nodes[acc.queued_head - 1].carrier_prev = tail;
    }
    acc.queued_head = p_queued_head;
  }
  if (cli_live) {
    auto& cli = tbl->conn[cli_idx - 1];
    acc.peer_dev = cli_dev;
    acc.peer_ino = cli_ino;
    acc.peer_idx = cli_idx;
    acc.peer_conn_seq = cli_seq;
    acc.peer_shut_rdwr |= cli.self_shut_rdwr;

    cli.peer_dev = adev;
    cli.peer_ino = aino;
    cli.peer_idx = aidx;
    cli.peer_conn_seq = acc_seq;
    if (!cli.has_xucred) {
      cli.peer_host_pid = listener.host_pid;
      cli.has_xucred = 1;
      cli.peer_is_guest = 1;
      cli.xucred = listener.xucred;
    }
  } else {
    // Client already closed before accept(): keep the snapshot on acc without
    // recreating a leaked Conn entry for the closed client.
    acc.peer_closed = 1;
  }
  meta_cache_unix_id(*m, adev, aino);
  m->unix_conn_idx.store(aidx, std::memory_order_relaxed);
  m->unix_conn_seq.store(acc_seq, std::memory_order_release);
  set_unix_carrier(conn_fd, true);
}

void unix_peer_note_shutdown_rdwr(int fd) {
  auto m = socket_meta(fd, false);
  if (!m) return;
  const uint32_t cidx = m->unix_conn_idx.load(std::memory_order_relaxed);
  const uint64_t cseq = m->unix_conn_seq.load(std::memory_order_acquire);
  if (!cidx || !cseq) return;
  auto* tbl = unix_peers();
  if (!tbl) return;
  shm::Hold hold(tbl->lock);
  auto& c = tbl->conn[cidx - 1];
  if (c.seq != cseq) return;
  c.self_shut_rdwr = 1;
  if (c.peer_idx && c.peer_conn_seq) {
    auto& peer = tbl->conn[c.peer_idx - 1];
    if (peer.seq == c.peer_conn_seq) peer.peer_shut_rdwr = 1;
  }
}

bool unix_peer_lookup_conn(int fd, UnixPeerTable::Conn* out) {
  auto m = socket_meta(fd, false);
  if (!m || !out) return false;
  const uint32_t cidx = m->unix_conn_idx.load(std::memory_order_relaxed);
  const uint64_t cseq = m->unix_conn_seq.load(std::memory_order_acquire);
  if (!cidx || !cseq) return false;
  auto* tbl = unix_peers();
  if (!tbl) return false;
  shm::Hold hold(tbl->lock);
  const auto& c = tbl->conn[cidx - 1];
  if (c.seq != cseq) return false;
  *out = c;
  return true;
}

bool unix_bound_is_closed(uint64_t srv_dev, uint64_t srv_ino, uint64_t bound_seq) {
  auto* tbl = unix_peers();
  if (!tbl || !bound_seq) return false;
  shm::Hold hold(tbl->lock);
  uint32_t idx = unix_find_bound_sock_locked(*tbl, srv_dev, srv_ino);
  if (!idx) return true;
  const auto& b = tbl->bound[idx - 1];
  return b.seq != bound_seq || b.closed != 0;
}

bool extract_unix_ref_token(const SocketMeta& m, UnixRefToken* out) {
  const uint64_t bseq = m.unix_bound_seq.load(std::memory_order_acquire);
  const uint64_t cseq = m.unix_conn_seq.load(std::memory_order_acquire);
  if (!bseq && !cseq) return false;
  out->dev = m.unix_sock_dev.load(std::memory_order_relaxed);
  out->ino = m.unix_sock_ino.load(std::memory_order_acquire);
  out->bound_idx = m.unix_bound_idx.load(std::memory_order_relaxed);
  out->bound_seq = bseq;
  out->conn_idx = m.unix_conn_idx.load(std::memory_order_relaxed);
  out->conn_seq = cseq;
  return true;
}

// Called under g_meta_lock in necp_before_fork().
void unix_peer_before_fork_locked(int32_t child_pid) {
  g_fork_bumped_refs.clear();
  g_fork_failed_meta.clear();
  g_fork_parent_pid = proc::self_pid();
  g_fork_child_pid = child_pid;
  if (g_fork_parent_pid <= 0 || !g_has_meta.load(std::memory_order_acquire)) return;
  auto* tbl = unix_peers();
  if (!tbl) return;
  std::vector<int> fp_sorted = g_fileport_owned_fds;
  std::sort(fp_sorted.begin(), fp_sorted.end());
  std::vector<std::pair<SocketMeta*, UnixRefToken>> items;
  for (size_t i = 0; i < g_fd_meta.size(); ++i) {
    if (!g_fd_meta[i]) continue;
    // Skip private fileport::owned duplicates: fileport::after_fork(true) closes
    // them in the child directly, so the child must never retain refs for them.
    if (!fp_sorted.empty() &&
        std::binary_search(fp_sorted.begin(), fp_sorted.end(), static_cast<int>(i)))
      continue;
    UnixRefToken tok{};
    if (!extract_unix_ref_token(*g_fd_meta[i], &tok)) continue;
    items.emplace_back(g_fd_meta[i].get(), tok);
  }
  if (items.empty()) return;
  std::sort(items.begin(), items.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });
  items.erase(std::unique(items.begin(), items.end(),
                          [](const auto& a, const auto& b) { return a.first == b.first; }),
              items.end());
  // Own child's pre-bumped refs under child's monotonic guest PID (or -parent_pid if no
  // child PID was supplied), never under g_fork_parent_pid, so parent SIGKILL cannot drop them.
  const int32_t target_owner = (child_pid > 0) ? child_pid : -g_fork_parent_pid;
  shm::Hold hold(tbl->lock);
  for (const auto& item : items) {
    SocketMeta* meta = item.first;
    const auto& tok = item.second;
    UnixRefToken bumped{tok.dev, tok.ino, 0, 0, 0, 0};
    if (tok.bound_idx && tok.bound_seq) {
      if (unix_add_owner_ref_locked(*tbl, target_owner, true, tok.bound_idx, tok.bound_seq)) {
        bumped.bound_idx = tok.bound_idx;
        bumped.bound_seq = tok.bound_seq;
      } else {
        g_fork_failed_meta.push_back({meta, true});
      }
    }
    if (tok.conn_idx && tok.conn_seq) {
      if (unix_add_owner_ref_locked(*tbl, target_owner, false, tok.conn_idx, tok.conn_seq)) {
        bumped.conn_idx = tok.conn_idx;
        bumped.conn_seq = tok.conn_seq;
      } else {
        g_fork_failed_meta.push_back({meta, false});
      }
    }
    if (bumped.bound_seq || bumped.conn_seq) g_fork_bumped_refs.push_back({meta, bumped});
  }
}

void unix_peer_finish_fork_locked(bool forked, bool is_child) {
  auto clear_meta_ref = [](SocketMeta* meta, bool is_bound) {
    if (!meta) return;
    if (is_bound) {
      meta->unix_bound_seq.store(0, std::memory_order_release);
      meta->unix_bound_idx.store(0, std::memory_order_relaxed);
    } else {
      meta->unix_conn_seq.store(0, std::memory_order_release);
      meta->unix_conn_idx.store(0, std::memory_order_relaxed);
    }
  };
  const int32_t target_owner = (g_fork_child_pid > 0) ? g_fork_child_pid : -g_fork_parent_pid;
  if (!forked) {
    if (!g_fork_bumped_refs.empty() && target_owner != 0) {
      if (auto* tbl = unix_peers()) {
        shm::Hold hold(tbl->lock);
        for (const auto& item : g_fork_bumped_refs) {
          if (item.tok.bound_idx && item.tok.bound_seq)
            unix_dec_owner_ref_locked(*tbl, target_owner, true, item.tok.bound_idx,
                                      item.tok.bound_seq);
          if (item.tok.conn_idx && item.tok.conn_seq)
            unix_dec_owner_ref_locked(*tbl, target_owner, false, item.tok.conn_idx,
                                      item.tok.conn_seq);
        }
      }
    }
  } else if (is_child) {
    if (!g_fileport_owned_fds.empty()) {
      for (int fp_fd : g_fileport_owned_fds) {
        if (fp_fd >= 0 && static_cast<size_t>(fp_fd) < g_fd_meta.size())
          g_fd_meta[fp_fd].reset();
        set_unix_carrier(fp_fd, false);
      }
      g_fileport_owned_fds.clear();
    }
    if (!g_pinned_rights_fds.empty()) {
      for (int pfd : g_pinned_rights_fds) close(pfd);
      g_pinned_rights_fds.clear();
    }
    for (const auto& fail : g_fork_failed_meta) clear_meta_ref(fail.meta, fail.is_bound);
    if (g_fork_child_pid <= 0 && !g_fork_bumped_refs.empty() && g_fork_parent_pid > 0) {
      const int32_t cur_pid = proc::self_pid();
      const int32_t staging_owner = -g_fork_parent_pid;
      if (auto* tbl = unix_peers()) {
        shm::Hold hold(tbl->lock);
        for (const auto& item : g_fork_bumped_refs) {
          if (item.tok.bound_idx && item.tok.bound_seq) {
            const bool ok = unix_add_owner_ref_locked(*tbl, cur_pid, true, item.tok.bound_idx,
                                                      item.tok.bound_seq);
            unix_dec_owner_ref_locked(*tbl, staging_owner, true, item.tok.bound_idx,
                                      item.tok.bound_seq);
            if (!ok) clear_meta_ref(item.meta, true);
          }
          if (item.tok.conn_idx && item.tok.conn_seq) {
            const bool ok = unix_add_owner_ref_locked(*tbl, cur_pid, false, item.tok.conn_idx,
                                                      item.tok.conn_seq);
            unix_dec_owner_ref_locked(*tbl, staging_owner, false, item.tok.conn_idx,
                                      item.tok.conn_seq);
            if (!ok) clear_meta_ref(item.meta, false);
          }
        }
      }
    }
  }
  g_fork_bumped_refs.clear();
  g_fork_failed_meta.clear();
  g_fork_parent_pid = 0;
  g_fork_child_pid = 0;
}

struct RightsSlot {
  int fd = -1;
  size_t cmsg_offset = 0;
};

struct UnixRightsGuard {
  std::vector<int> pinned_fds;
  std::vector<InFlightToken> attached;
  int err = 0;
  bool committed = false;

  UnixRightsGuard() = default;
  UnixRightsGuard(int carrier_fd, std::vector<uint8_t>& control,
                  const std::vector<RightsSlot>& slots, bool is_unix_sock, bool is_dgram_sock,
                  bool has_name, const Address& dst_addr) {
    if (!is_unix_sock || slots.empty()) return;
    std::vector<UnixRefToken> want;
    uint64_t named_pdev = 0, named_pino = 0;
    const bool have_named_path = has_name && unix_path_id(dst_addr, &named_pdev, &named_pino);
    {
      std::lock_guard<std::mutex> hold(g_meta_lock);
      for (const auto& rs : slots) {
        // Pin each open file description before reading g_fd_meta[fd] and rewrite the
        // cmsg payload to send the pinned fd, eliminating concurrent close/reuse TOCTOU.
        int pfd = fcntl(rs.fd, F_DUPFD_CLOEXEC, 2000 /* fileport::kPrivate */);
        if (pfd < 0 && (errno == EINVAL || errno == EMFILE))
          pfd = fcntl(rs.fd, F_DUPFD_CLOEXEC, 0);
        if (pfd < 0) {
          err = d::err(errno);
          return;
        }
        pinned_fds.push_back(pfd);
        g_pinned_rights_fds.push_back(pfd);
        memcpy(control.data() + rs.cmsg_offset, &pfd, sizeof pfd);
        if (rs.fd >= 0 && static_cast<size_t>(rs.fd) < g_fd_meta.size() && g_fd_meta[rs.fd]) {
          UnixRefToken tok{};
          uint64_t pdev = 0, pino = 0;
          if (extract_unix_ref_token(*g_fd_meta[rs.fd], &tok) && sock_id(pfd, &pdev, &pino) &&
              pdev == tok.dev && pino == tok.ino) {
            want.push_back(tok);
          }
        }
      }
      if (!want.empty()) {
        if (auto* tbl = unix_peers()) {
          uint32_t ccidx = 0;
          uint64_t ccseq = 0;
          if (!has_name && carrier_fd >= 0 && static_cast<size_t>(carrier_fd) < g_fd_meta.size() &&
              g_fd_meta[carrier_fd]) {
            ccidx = g_fd_meta[carrier_fd]->unix_conn_idx.load(std::memory_order_relaxed);
            ccseq = g_fd_meta[carrier_fd]->unix_conn_seq.load(std::memory_order_acquire);
          }
          shm::Hold tbl_hold(tbl->lock);
          // Resolve the exact tracked guest receiver before sendmsg(); external host peers and
          // untracked abstract sockets get no InFlightRef (so they can never leak globally).
          uint8_t rkind = UnixPeerTable::kCarrierDetached;
          uint32_t ridx = 0;
          uint64_t rseq = 0;
          if (has_name) {
            if (have_named_path) {
              uint32_t bidx = unix_find_bound_path_locked(*tbl, named_pdev, named_pino,
                                                          is_dgram_sock ? 1 : 0);
              if (bidx && !tbl->bound[bidx - 1].closed) {
                rkind = UnixPeerTable::kCarrierBound;
                ridx = bidx;
                rseq = tbl->bound[bidx - 1].seq;
              }
            }
          } else if (ccidx && ccseq && ccidx <= UnixPeerTable::kMaxConn &&
                     tbl->conn[ccidx - 1].seq == ccseq) {
            const auto& c = tbl->conn[ccidx - 1];
            if (c.peer_idx && c.peer_conn_seq &&
                tbl->conn[c.peer_idx - 1].seq == c.peer_conn_seq) {
              rkind = UnixPeerTable::kCarrierConn;
              ridx = c.peer_idx;
              rseq = c.peer_conn_seq;
            } else if (c.pending_idx && c.pending_seq &&
                       tbl->pending[c.pending_idx - 1].seq == c.pending_seq) {
              rkind = UnixPeerTable::kCarrierPending;
              ridx = c.pending_idx;
              rseq = c.pending_seq;
            } else if (c.has_dgram_peer && c.peer_bound_seq) {
              if (uint32_t bidx = unix_find_bound_sock_locked(*tbl, c.peer_dev, c.peer_ino)) {
                if (tbl->bound[bidx - 1].seq == c.peer_bound_seq && !tbl->bound[bidx - 1].closed) {
                  rkind = UnixPeerTable::kCarrierBound;
                  ridx = bidx;
                  rseq = c.peer_bound_seq;
                }
              }
            }
          }
          if (rkind != UnixPeerTable::kCarrierDetached && ridx && rseq) {
            for (const auto& tok : want) {
              if (tok.bound_idx && tok.bound_seq) {
                InFlightToken it = unix_attach_inflight_ref_locked(
                    *tbl, true, tok.bound_idx, tok.bound_seq, rkind, ridx, rseq);
                if (it.idx) attached.push_back(it);
              }
              if (tok.conn_idx && tok.conn_seq) {
                InFlightToken it = unix_attach_inflight_ref_locked(
                    *tbl, false, tok.conn_idx, tok.conn_seq, rkind, ridx, rseq);
                if (it.idx) attached.push_back(it);
              }
            }
          }
        }
      }
    }
  }
  void commit() { committed = true; }
  ~UnixRightsGuard() {
    if (!committed && !attached.empty()) {
      if (auto* tbl = unix_peers()) {
        shm::Hold hold(tbl->lock);
        for (const auto& it : attached) unix_detach_inflight_node_locked(*tbl, it.idx, it.seq);
      }
    }
    if (!pinned_fds.empty()) {
      std::lock_guard<std::mutex> hold(g_meta_lock);
      for (int pfd : pinned_fds) {
        std::erase(g_pinned_rights_fds, pfd);
        close(pfd);
      }
      pinned_fds.clear();
    }
  }
  UnixRightsGuard(const UnixRightsGuard&) = delete;
  UnixRightsGuard& operator=(const UnixRightsGuard&) = delete;
};

void meta_close_unix(int fd) {
  if (!g_has_meta.load(std::memory_order_acquire) || fd < 0) return;
  UnixRefToken tok{};
  bool release = false;
  {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    std::erase(g_fileport_owned_fds, fd);
    set_unix_carrier(fd, false);
    if (static_cast<size_t>(fd) >= g_fd_meta.size() || !g_fd_meta[fd]) return;
    auto m = std::move(g_fd_meta[fd]);
    if (extract_unix_ref_token(*m, &tok)) {
      bool still_open = false;
      for (const auto& cur : g_fd_meta) {
        if (cur == m) { still_open = true; break; }
      }
      release = !still_open;
    }
  }
  if (!release) return;
  if (auto* tbl = unix_peers()) {
    const int32_t owner_pid = proc::self_pid();
    shm::Hold hold(tbl->lock);
    if (tok.bound_idx && tok.bound_seq)
      unix_dec_owner_ref_locked(*tbl, owner_pid, true, tok.bound_idx, tok.bound_seq);
    if (tok.conn_idx && tok.conn_seq)
      unix_dec_owner_ref_locked(*tbl, owner_pid, false, tok.conn_idx, tok.conn_seq);
  }
}

bool close_raw_rights_msg(int carrier_fd, msghdr& msg, bool peek) {
  bool saw = false;
  for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
      saw = true;
      size_t n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      const int* fds = reinterpret_cast<const int*>(CMSG_DATA(c));
      for (size_t i = 0; i < n; ++i) {
        if (!peek) unix_peer_release_raw_fd(fds[i], carrier_fd);
        close(fds[i]);
      }
    }
  }
  return saw;
}

ssize_t unix_recv_discard_rights(int fd, iovec* iovs, int count, int flags,
                                 sockaddr* src = nullptr, socklen_t* src_len = nullptr) {
  alignas(cmsghdr) uint8_t cbuf[CMSG_SPACE(253 * sizeof(int))];
  msghdr msg{};
  msg.msg_name = src;
  msg.msg_namelen = src_len ? *src_len : 0;
  msg.msg_iov = iovs;
  msg.msg_iovlen = count;
  msg.msg_control = cbuf;
  msg.msg_controllen = sizeof cbuf;
  ssize_t r = recvmsg(fd, &msg, flags);
  if (r < 0) return r;
  if (src_len) *src_len = msg.msg_namelen;
  close_raw_rights_msg(fd, msg, (flags & MSG_PEEK) != 0);
  return r;
}

// Translate Darwin MSG_* flags (XNU bsd/sys/socket.h) to Linux equivalents.
int message_flags(uint32_t flags) {
  return ((flags & 0x1) ? MSG_OOB : 0) | ((flags & 2) ? MSG_PEEK : 0) |
         ((flags & 0x40) ? MSG_WAITALL : 0) | ((flags & 0x80) ? MSG_DONTWAIT : 0) |
         ((flags & 0x80000) ? MSG_NOSIGNAL : 0);
}

// Control messages: Darwin's header is 32-bit length, level, type (data at 12, each
// message 4-byte aligned); Linux's has a size_t length (data at 16, 8-byte aligned).
// Origins: XNU bsd/sys/socket.h (SOL_SOCKET 0xffff, SCM_RIGHTS 1),
// bsd/netinet/in.h (IP_TOS 3, IP_TTL 4, IP_RECVDSTADDR 7, IP_RECVIF 20, IP_RECVTTL 24,
// IP_PKTINFO 26, IP_RECVTOS 27), and bsd/netinet6/in6.h (IPV6_2292PKTINFO 19,
// IPV6_2292HOPLIMIT 20, IPV6_TCLASS 36, IPV6_RECVHOPLIMIT 37, IPV6_PKTINFO 46,
// IPV6_HOPLIMIT 47, IPV6_RECVPKTINFO 61).
constexpr int kDarwinSolSocket = 0xffff;
constexpr int kDarwinIpTos = 3;
constexpr int kDarwinIpTtl = 4;
constexpr int kDarwinIpRecvDstAddr = 7;
constexpr int kDarwinIpRecvIf = 20;
constexpr int kDarwinIpRecvTtl = 24;
constexpr int kDarwinIpPktInfo = 26;
constexpr int kDarwinIpRecvTos = 27;
constexpr int kDarwinIpv62292PktInfo = 19;
constexpr int kDarwinIpv62292HopLimit = 20;
constexpr int kDarwinIpv6Tclass = 36;
constexpr int kDarwinIpv6RecvHopLimit = 37;
constexpr int kDarwinIpv6PktInfo = 46;
constexpr int kDarwinIpv6HopLimit = 47;
constexpr int kDarwinIpv6RecvPktInfo = 61;
constexpr int kLinuxIpPktInfo = 8;
constexpr int kLinuxIpv6RecvPktInfo = 49;
constexpr int kLinuxIpv6PktInfo = 50;
constexpr int kLinuxIpv6RecvHopLimit = 51;
constexpr int kLinuxIpv6HopLimit = 52;
constexpr int kLinuxIpv6RecvTclass = 66;
constexpr int kLinuxIpv6Tclass = 67;
constexpr uint32_t kDarwinCmsgHeader = 12;
constexpr uint32_t kMaxPassedFds = 253;  // Linux's SCM_MAX_FD
constexpr uint32_t darwin_cmsg_align(uint32_t n) { return (n + 3) & ~3u; }

// What XNU makes of a control message it has no use for depends on the socket
// (tests/abi/sendcontrol.c). A datagram to the network goes out without it, also where its
// length is wrong: Network.framework gives each packet its traffic class so
// (SO_TRAFFIC_CLASS), and the class only orders packets in the interface's queue, which is
// the host's. Only an IPv6 socket refuses an IPv6 option it does not know. A local socket
// takes descriptors and nothing else. (One that stands for a loopback UDP port, lo_convert,
// does not get here: its sends leave the control messages out.)
enum class ControlFor { kIPv4Datagram, kIPv6Datagram, kLocal, kOther };
ControlFor control_for(int fd) {
  int domain = 0, type = 0;
  socklen_t n = sizeof domain;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &n) != 0) return ControlFor::kOther;
  if (domain == AF_UNIX) return ControlFor::kLocal;
  n = sizeof type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &n) != 0 || type != SOCK_DGRAM) return ControlFor::kOther;
  return domain == AF_INET    ? ControlFor::kIPv4Datagram
         : domain == AF_INET6 ? ControlFor::kIPv6Datagram
                              : ControlFor::kOther;
}

// The guest's control messages for a send on `sock` as Linux's, into `out`. Returns 0 or a
// Darwin errno.
int control_to_host(int sock, uint64_t addr, uint32_t len, std::vector<uint8_t>& out,
                    std::vector<RightsSlot>* rights_slots = nullptr) {
  if (len < kDarwinCmsgHeader) return d::EINVAL_;
  if (len > 65536) return d::EINVAL_;
  if (!vm::range_in_guest(addr, len)) return d::EFAULT_;
  std::vector<uint8_t> raw(len);
  if (!copy_in(raw.data(), addr, len)) return d::EFAULT_;
  const uint8_t* p = raw.data();
  std::vector<int> fds;
  fds.reserve(kMaxPassedFds);
  struct HostCmsg {
    int level = 0;
    int type = 0;
    uint32_t plen = 0;
    uint8_t payload[24]{};
  };
  std::vector<HostCmsg> items;
  bool have_tos = false;

  for (uint32_t at = 0; at + kDarwinCmsgHeader <= len;) {
    uint32_t clen;
    int32_t level, type;
    memcpy(&clen, p + at, 4);
    memcpy(&level, p + at + 4, 4);
    memcpy(&type, p + at + 8, 4);
    if (clen < kDarwinCmsgHeader || clen > len - at) {
      const ControlFor kind = control_for(sock);
      if (kind == ControlFor::kIPv4Datagram || kind == ControlFor::kIPv6Datagram) break;
      return d::EINVAL_;
    }
    const uint8_t* cdata = p + at + kDarwinCmsgHeader;
    const uint32_t dlen = clen - kDarwinCmsgHeader;
    if (level == kDarwinSolSocket && type == SCM_RIGHTS) {
      uint32_t count = dlen / 4;
      if (count > kMaxPassedFds - fds.size()) return d::EINVAL_;
      for (uint32_t i = 0; i < count; ++i) {
        int fd;
        memcpy(&fd, cdata + 4 * i, 4);
        if (is_open_receiver(fd)) return d::EBADF_;
        if (torch::is_writable_fd(fd)) return d::EPERM_;
        kevent::prepare_poll_fd(fd);
        fds.push_back(fd);
      }
    } else if (local_dgram(sock)) {
      return d::EINVAL_;
    } else if (level == IPPROTO_IP && type == kDarwinIpPktInfo) {
      if (dlen < 12) return d::EINVAL_;
      HostCmsg hc{IPPROTO_IP, kLinuxIpPktInfo, 12};
      memcpy(hc.payload, cdata, 12);
      uint32_t ifidx = 0;
      memcpy(&ifidx, hc.payload, 4);
      ifidx = guest_ifindex_to_host(ifidx);
      memcpy(hc.payload, &ifidx, 4);
      items.push_back(hc);
    } else if (level == IPPROTO_IP && type == kDarwinIpTos) {
      // XNU's ip_tos_from_control uses the first integer's low byte. A
      // socket-wide option would also mark unrelated sends on this socket.
      if (!have_tos && dlen == sizeof(int)) {
        int val;
        memcpy(&val, cdata, sizeof val);
        val &= 0xff;
        HostCmsg hc{IPPROTO_IP, IP_TOS, sizeof(int)};
        memcpy(hc.payload, &val, sizeof val);
        items.push_back(hc);
        have_tos = true;
      }
    } else if (level == IPPROTO_IP && type == kDarwinIpTtl) {
      if (dlen != 1 && dlen != 4) return d::EINVAL_;
      int val = 0;
      if (dlen == 1) val = cdata[0];
      else memcpy(&val, cdata, 4);
      if (val <= 0 || val > 255) return d::EINVAL_;
      HostCmsg hc{IPPROTO_IP, IP_TTL, sizeof(int)};
      memcpy(hc.payload, &val, sizeof val);
      items.push_back(hc);
    } else if (level == IPPROTO_IPV6 &&
               (type == kDarwinIpv6PktInfo || type == kDarwinIpv62292PktInfo)) {
      if (dlen < 20) return d::EINVAL_;
      HostCmsg hc{IPPROTO_IPV6, kLinuxIpv6PktInfo, 20};
      memcpy(hc.payload, cdata, 20);
      if (is_ipv6_link_scoped(hc.payload)) {
        hc.payload[2] = 0;
        hc.payload[3] = 0;
      }
      uint32_t ifidx = 0;
      memcpy(&ifidx, hc.payload + 16, 4);
      ifidx = guest_ifindex_to_host(ifidx);
      memcpy(hc.payload + 16, &ifidx, 4);
      items.push_back(hc);
    } else if (level == IPPROTO_IPV6 &&
               (type == kDarwinIpv6HopLimit || type == kDarwinIpv62292HopLimit ||
                type == kDarwinIpv6Tclass)) {
      if (dlen != sizeof(int)) return d::EINVAL_;
      int val = 0;
      memcpy(&val, cdata, sizeof val);
      // RFC 3542: -1 restores kernel default; 0..255 sets explicit hop-limit / traffic-class.
      if (val < -1 || val > 255) return d::EINVAL_;
      const int ltype = (type == kDarwinIpv6Tclass) ? kLinuxIpv6Tclass : kLinuxIpv6HopLimit;
      HostCmsg hc{IPPROTO_IPV6, ltype, sizeof(int)};
      memcpy(hc.payload, &val, sizeof val);
      items.push_back(hc);
    } else {
      switch (control_for(sock)) {
        case ControlFor::kIPv4Datagram: break;
        case ControlFor::kIPv6Datagram:
          if (level == IPPROTO_IPV6) return d::ENOPROTOOPT_;
          break;
        case ControlFor::kLocal: return d::EINVAL_;
        case ControlFor::kOther: return d::ENOTSUP_;
      }
    }
    at += darwin_cmsg_align(clen);
  }

  size_t total_space = 0;
  if (!fds.empty()) total_space += CMSG_SPACE(fds.size() * sizeof(int));
  for (const auto& hc : items) total_space += CMSG_SPACE(hc.plen);
  if (total_space == 0) return 0;

  out.assign(total_space, 0);
  uint8_t* cur = out.data();
  if (!fds.empty()) {
    size_t pay = fds.size() * sizeof(int);
    auto* c = reinterpret_cast<cmsghdr*>(cur);
    c->cmsg_len = CMSG_LEN(pay);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    memcpy(CMSG_DATA(c), fds.data(), pay);
    if (rights_slots) {
      const size_t base_off = static_cast<size_t>(CMSG_DATA(c) - out.data());
      for (size_t i = 0; i < fds.size(); ++i)
        rights_slots->push_back({fds[i], base_off + i * sizeof(int)});
    }
    cur += CMSG_SPACE(pay);
  }
  for (const auto& hc : items) {
    auto* c = reinterpret_cast<cmsghdr*>(cur);
    c->cmsg_len = CMSG_LEN(hc.plen);
    c->cmsg_level = hc.level;
    c->cmsg_type = hc.type;
    memcpy(CMSG_DATA(c), hc.payload, hc.plen);
    cur += CMSG_SPACE(hc.plen);
  }
  return 0;
}

// Linux's received control messages into the guest's buffer as Darwin's; descriptors
// that do not fit are closed and the message marked truncated. Returns the bytes written.
uint32_t control_to_guest(int fd, msghdr& msg, uint8_t* dst, uint32_t room, bool* truncated,
                          std::vector<int>* received_fds = nullptr, bool peek = false) {
  uint32_t at = 0;
  const uint8_t rmask = get_recv_cmsg_mask(fd);
  // Collect IPv4 fields before emitting them in XNU ip_savecontrol order,
  // independently of Linux's control-message order.
  uint8_t pkt[12] = {}, sdl[20] = {}, v4m = 0;
  int ttl = -1, tos = -1;
  auto emit_cmsg = [&](int32_t level, int32_t type, const void* payload, uint32_t plen) {
    uint32_t clen = kDarwinCmsgHeader + plen;
    if (room < at + clen) {
      *truncated = true;
      return;
    }
    memcpy(dst + at, &clen, 4);
    memcpy(dst + at + 4, &level, 4);
    memcpy(dst + at + 8, &type, 4);
    if (plen) memcpy(dst + at + kDarwinCmsgHeader, payload, plen);
    at = std::min(room, darwin_cmsg_align(clen) + at);
  };
  for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
      size_t n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      const int* fds = reinterpret_cast<const int*>(CMSG_DATA(c));
      size_t fit = room >= at + kDarwinCmsgHeader ? (room - at - kDarwinCmsgHeader) / 4 : 0;
      fit = std::min(fit, n);
      for (size_t i = fit; i < n; ++i) {
        if (!peek) unix_peer_release_raw_fd(fds[i], fd);
        close(fds[i]);
      }
      if (fit < n) *truncated = true;
      if (!fit) continue;
      uint32_t clen = static_cast<uint32_t>(kDarwinCmsgHeader + fit * 4);
      int32_t level = kDarwinSolSocket, type = SCM_RIGHTS;
      memcpy(dst + at, &clen, 4);
      memcpy(dst + at + 4, &level, 4);
      memcpy(dst + at + 8, &type, 4);
      memcpy(dst + at + kDarwinCmsgHeader, fds, fit * 4);
      for (size_t i = 0; i < fit; ++i) {
        set_inert_ctl(fds[i], false);
        set_local_dgram(fds[i], local_dgram_probe(fds[i]));
        const bool tcp_unconn = tcp_never_connected(fds[i]);
        unix_peer_adopt_received(fds[i], peek, fd, nullptr);
        if (tcp_unconn) {
          socket_meta(fds[i], true);
          set_tcp_unconnected(fds[i], true);
        }
        fsevents::fd_received(fds[i]);
        if (received_fds) received_fds->push_back(fds[i]);
      }
      at = std::min(room, darwin_cmsg_align(clen) + at);
    } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == kLinuxIpPktInfo &&
               c->cmsg_len >= CMSG_LEN(12)) {
      memcpy(pkt, CMSG_DATA(c), 12);
      uint32_t ifidx = 0;
      memcpy(&ifidx, pkt, 4);
      uint32_t gif = ifidx != 0 ? host_ifindex_to_guest(ifidx) : kInterfaceIndex;
      if (ifidx != 0) memcpy(pkt, &gif, 4);
      v4m = rmask & (kRecvIpPktInfo | kRecvIpDstAddr | kRecvIpIf);
      if (!v4m) v4m = kRecvIpPktInfo;
      if (v4m & kRecvIpIf) {
        sdl[0] = 20;
        sdl[1] = 18;  // AF_LINK (XNU bsd/net/if_dl.h)
        uint16_t sdl_idx = static_cast<uint16_t>(gif);
        memcpy(sdl + 2, &sdl_idx, 2);
        sdl[4] = gif == 1 ? 0x18 /*IFT_LOOP*/ : 0x06 /*IFT_ETHER*/;
        char ifname[IFNAMSIZ] = {};
        const char* nm = gif == 1 ? "lo0"
                                  : (gif == kInterfaceIndex ? "en0" : if_indextoname(ifidx, ifname));
        if (!nm || !*nm) nm = "en0";
        uint8_t nlen = static_cast<uint8_t>(std::min<size_t>(strlen(nm), 11u));
        sdl[5] = nlen;
        sdl[6] = 0;
        memcpy(sdl + 8, nm, nlen);
      }
    } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == kLinuxIpv6PktInfo &&
               c->cmsg_len >= CMSG_LEN(20)) {
      uint8_t pkt6[20];
      memcpy(pkt6, CMSG_DATA(c), 20);
      uint32_t ifidx = 0;
      memcpy(&ifidx, pkt6 + 16, 4);
      if (ifidx != 0) {
        uint32_t gif = host_ifindex_to_guest(ifidx);
        memcpy(pkt6 + 16, &gif, 4);
      }
      uint8_t v6p = rmask & (kRecvIpv6PktInfo | kRecvIpv62292Pkt);
      if (!v6p) v6p = kRecvIpv6PktInfo;
      if (v6p & kRecvIpv6PktInfo) emit_cmsg(IPPROTO_IPV6, kDarwinIpv6PktInfo, pkt6, 20);
      if (v6p & kRecvIpv62292Pkt) emit_cmsg(IPPROTO_IPV6, kDarwinIpv62292PktInfo, pkt6, 20);
    } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL &&
               c->cmsg_len >= CMSG_LEN(sizeof(int))) {
      // XNU ip_savecontrol emits IP_RECVTTL (24) with a 1-byte u_char TTL payload.
      int ttl_val = 0;
      memcpy(&ttl_val, CMSG_DATA(c), sizeof ttl_val);
      ttl = static_cast<uint8_t>(ttl_val);
    } else if (c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TOS &&
               c->cmsg_len >= CMSG_LEN(1)) {
      tos = *reinterpret_cast<const uint8_t*>(CMSG_DATA(c));
    } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == kLinuxIpv6HopLimit &&
               c->cmsg_len >= CMSG_LEN(sizeof(int))) {
      uint8_t v6h = rmask & (kRecvIpv6HopLimit | kRecvIpv62292Hop);
      if (!v6h) v6h = kRecvIpv6HopLimit;
      if (v6h & kRecvIpv6HopLimit) emit_cmsg(IPPROTO_IPV6, kDarwinIpv6HopLimit, CMSG_DATA(c), 4);
      if (v6h & kRecvIpv62292Hop) emit_cmsg(IPPROTO_IPV6, kDarwinIpv62292HopLimit, CMSG_DATA(c), 4);
    } else if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == kLinuxIpv6Tclass &&
               c->cmsg_len >= CMSG_LEN(sizeof(int))) {
      emit_cmsg(IPPROTO_IPV6, kDarwinIpv6Tclass, CMSG_DATA(c), 4);
    }
  }
  // XNU copyout_control copies a byte prefix of each aligned record. Exhausting
  // the buffer at a record boundary stops before the next record; only a cut
  // within a record sets MSG_CTRUNC. SCM_RIGHTS above still needs whole fd slots.
  auto emit_ipv4 = [&](int32_t type, const void* payload, uint32_t plen) {
    if (at == room) return;
    const uint32_t header[] = {kDarwinCmsgHeader + plen, IPPROTO_IP, static_cast<uint32_t>(type)};
    uint8_t record[32] = {};  // Largest IPv4 payload here is the 20-byte sockaddr_dl.
    memcpy(record, header, sizeof header);
    memcpy(record + sizeof header, payload, plen);
    uint32_t space = darwin_cmsg_align(header[0]);
    uint32_t n = std::min(room - at, space);
    memcpy(dst + at, record, n);
    at += n;
    if (n < space) *truncated = true;
  };
  if (v4m & kRecvIpDstAddr) emit_ipv4(kDarwinIpRecvDstAddr, pkt + 8, 4);
  if (v4m & kRecvIpIf) emit_ipv4(kDarwinIpRecvIf, sdl, sizeof sdl);
  if (ttl >= 0) {
    uint8_t value = static_cast<uint8_t>(ttl);
    emit_ipv4(kDarwinIpRecvTtl, &value, 1);
  }
  if (v4m & kRecvIpPktInfo) emit_ipv4(kDarwinIpPktInfo, pkt, sizeof pkt);
  if (tos >= 0) {
    uint8_t value = static_cast<uint8_t>(tos);
    emit_ipv4(kDarwinIpRecvTos, &value, 1);
  }
  if (msg.msg_flags & MSG_CTRUNC) *truncated = true;
  return at;
}

// A CarPlay endpoint is always IPv4, including the IPv4 leg of a dual-stack socket.
uint32_t carplay_ip(const sockaddr_storage& sa) {
  if (sa.ss_family == AF_INET) return reinterpret_cast<const sockaddr_in&>(sa).sin_addr.s_addr;
  if (sa.ss_family != AF_INET6) return 0;
  const auto& ip = reinterpret_cast<const sockaddr_in6&>(sa).sin6_addr;
  uint32_t v4 = 0;
  if (IN6_IS_ADDR_V4MAPPED(&ip)) memcpy(&v4, ip.s6_addr + 12, 4);
  return v4;
}

uint16_t carplay_port(const sockaddr_storage& sa) {
  if (sa.ss_family == AF_INET) return reinterpret_cast<const sockaddr_in&>(sa).sin_port;
  if (sa.ss_family == AF_INET6) return reinterpret_cast<const sockaddr_in6&>(sa).sin6_port;
  return 0;
}

// airplayd's ServerSocketPairOpen opens an ephemeral port (port=0) on one
// address family first, then binds the companion family to that exact
// kernel-assigned port. Track those ephemeral ports per CarPlay epoch so the
// companion IPv4 / dual-stack socket is scoped onto the CarPlay Wi-Fi link
// while well-known receiver ports (e.g. 7000) remain loopback-only.
struct CarPlayPairedPort {
  uint32_t epoch = 0;
  uint16_t port_be = 0;
};
constexpr size_t kCarPlayPairedPorts = 16;
CarPlayPairedPort g_carplay_paired_ports[kCarPlayPairedPorts]{};
size_t g_carplay_paired_cursor = 0;

void record_paired_carplay_port(uint32_t epoch, uint16_t port_be) {
  if (!epoch || !port_be) return;
  std::lock_guard<std::mutex> lock(g_meta_lock);
  for (auto& slot : g_carplay_paired_ports) {
    if (slot.epoch == epoch && slot.port_be == port_be) return;
  }
  g_carplay_paired_ports[g_carplay_paired_cursor++ % kCarPlayPairedPorts] = {epoch, port_be};
}

bool is_paired_carplay_port(uint32_t epoch, uint16_t port_be) {
  if (!epoch || !port_be) return false;
  std::lock_guard<std::mutex> lock(g_meta_lock);
  for (const auto& slot : g_carplay_paired_ports) {
    if (slot.epoch == epoch && slot.port_be == port_be) return true;
  }
  return false;
}

uint16_t bound_port_be(int fd) {
  sockaddr_storage ss{};
  socklen_t slen = sizeof ss;
  if (getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &slen) != 0) return 0;
  if (ss.ss_family == AF_INET) return reinterpret_cast<const sockaddr_in&>(ss).sin_port;
  if (ss.ss_family == AF_INET6) return reinterpret_cast<const sockaddr_in6&>(ss).sin6_port;
  return 0;
}

uint64_t carplay_scope(const wifi::CarPlayLink& link) {
  return uint64_t(link.epoch) << 32 | link.peer;
}

// A broadcast address can never be the peer. Keep this marker across dup
// while the panel is binding the socket, and permanently if it may have
// changed the route without the guest acquiring a valid, watched session.
constexpr uint64_t kCarPlayBlocked = UINT64_MAX;
std::atomic<bool> g_has_carplay_sockets{false};

bool scope_carplay(int fd, SocketMeta& meta, const wifi::CarPlayLink& link) {
  g_has_carplay_sockets.store(true, std::memory_order_release);
  uint64_t was = 0;
  if (!meta.carplay.compare_exchange_strong(was, kCarPlayBlocked)) return was == carplay_scope(link);

  // The number may be closed and reused during the round trip. Send a
  // pinned reference so failure can shut down only the original socket.
  int pinned = fcntl(fd, F_DUPFD_CLOEXEC, 0);
  auto current = [&] { return socket_meta(fd, false).get() == &meta; };
  auto result = pinned >= 0 && current() ? wifi::bind_carplay_socket(pinned, link) : wifi::BindResult::kNotSent;
  bool ok = result == wifi::BindResult::kConfirmed && current() && wifi::watch_carplay_socket(fd, link, pinned);
  if (ok) meta.carplay.store(carplay_scope(link), std::memory_order_release);
  else if (result == wifi::BindResult::kNotSent) meta.carplay.store(0, std::memory_order_release);
  else shutdown(pinned, SHUT_RDWR);
  if (pinned >= 0) close(pinned);
  return ok;
}

// Source selection for mDNS belongs to the datagram. The responder may use
// this same socket for another interface immediately after a session ends.
int carplay_host_ifindex(uint32_t local_ip) {
  if (!local_ip) return 0;
  int best = 0;
  ifaddrs* list = nullptr;
  if (getifaddrs(&list) == 0 && list) {
    for (ifaddrs* it = list; it; it = it->ifa_next) {
      if (!it->ifa_name || !it->ifa_addr || !(it->ifa_flags & IFF_UP) ||
          (it->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT)))
        continue;
      if (it->ifa_addr->sa_family == AF_INET &&
          reinterpret_cast<sockaddr_in*>(it->ifa_addr)->sin_addr.s_addr == local_ip) {
        uint32_t idx = if_nametoindex(it->ifa_name);
        if (idx > 1) {
          best = static_cast<int>(idx);
          break;
        }
      }
    }
    freeifaddrs(list);
  }
  return best;
}

int carplay_mdns(const wifi::CarPlayLink& link, std::vector<uint8_t>& control,
                 bool force_carplay = false, int matched_ifindex = 0) {
  const int display = carplay_host_ifindex(link.local);
  in_pktinfo info{};
  cmsghdr* selected = nullptr;
  msghdr msg{};
  msg.msg_control = control.data();
  msg.msg_controllen = control.size();
  for (auto* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == kLinuxIpv6PktInfo) {
      if (c->cmsg_len != CMSG_LEN(sizeof(in6_pktinfo))) return d::EINVAL_;
      in6_pktinfo info6{};
      memcpy(&info6, CMSG_DATA(c), sizeof info6);
      if (!force_carplay) {
        if (info6.ipi6_ifindex && static_cast<int>(info6.ipi6_ifindex) != display) return 0;
        if (!info6.ipi6_ifindex && !IN6_IS_ADDR_UNSPECIFIED(&info6.ipi6_addr)) {
          uint32_t v4 = 0;
          if (!IN6_IS_ADDR_V4MAPPED(&info6.ipi6_addr)) return 0;
          memcpy(&v4, info6.ipi6_addr.s6_addr + 12, 4);
          if (v4 != link.local) return 0;
        }
      }
      continue;
    }
    if (c->cmsg_level != IPPROTO_IP || c->cmsg_type != kLinuxIpPktInfo) continue;
    if (c->cmsg_len != CMSG_LEN(sizeof info)) return d::EINVAL_;
    // control_to_host already translated the interface. A datagram for
    // another link (including lo0) need not have a usable display route,
    // unless try_send_carplay_mdns already classified it as CarPlay before
    // auxiliary setup.
    memcpy(&info, CMSG_DATA(c), sizeof info);
    if (!force_carplay) {
      if (info.ipi_ifindex && info.ipi_ifindex != display) return 0;
      if (!info.ipi_ifindex && info.ipi_spec_dst.s_addr && info.ipi_spec_dst.s_addr != link.local)
        return 0;
    }
    selected = c;
  }
  if (display <= 1 || (matched_ifindex && display != matched_ifindex) || wifi::carplay_link() != link)
    return d::err(ENETUNREACH);
  info.ipi_ifindex = display;
  info.ipi_spec_dst.s_addr = link.local;
  if (selected) {
    memcpy(CMSG_DATA(selected), &info, sizeof info);
    return 0;
  }
  size_t end = control.size();
  control.resize(end + CMSG_SPACE(sizeof info), 0);
  auto* c = reinterpret_cast<cmsghdr*>(control.data() + end);
  c->cmsg_level = IPPROTO_IP;
  c->cmsg_type = kLinuxIpPktInfo;
  c->cmsg_len = CMSG_LEN(sizeof info);
  memcpy(CMSG_DATA(c), &info, sizeof info);
  return 0;
}

// Per-process auxiliary IPv4 mDNS sender bound via Android Network.bindSocket() for
// local-only restricted CarPlay Wi-Fi networks (WifiNetworkSpecifier on Android 11-16).
// The cached multicast sender is connect()-ed to 224.0.0.251:5353 so Linux's UDP inbound
// lookup can never match an incoming peer packet onto it, leaving mDNSResponder's own
// sockets intact for reception and post-CarPlay traffic. Unicast QU replies are restricted
// strictly to the negotiated single IPv4 peer.
// All live auxiliary descriptors (in construction, cached, retired-in-flight, or short-lived
// unicast) are tracked in g_carplay_mdns_live_fds under g_meta_lock (held across fork) so
// Fork/Spawn cleanup closes every inherited auxiliary socket in the child.
std::vector<int> g_carplay_mdns_live_fds;  // g_meta_lock

int open_carplay_mdns_socket() {
  std::lock_guard<std::mutex> lock(g_meta_lock);
  int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (s >= 0) g_carplay_mdns_live_fds.push_back(s);
  return s;
}

void close_carplay_mdns_fd(int fd) {
  if (fd < 0) return;
  int saved_errno = errno;
  {
    std::lock_guard<std::mutex> lock(g_meta_lock);
    std::erase(g_carplay_mdns_live_fds, fd);
    close(fd);
  }
  errno = saved_errno;
}

int move_carplay_mdns_to_private_fd(int fd) {
  if (fd < 0) return -1;
  std::lock_guard<std::mutex> lock(g_meta_lock);
  int high = fcntl(fd, F_DUPFD_CLOEXEC, 2000);
  if (high >= 0) {
    std::erase(g_carplay_mdns_live_fds, fd);
    close(fd);
    g_carplay_mdns_live_fds.push_back(high);
    return high;
  }
  return fd;
}

struct ScopedCarPlayMdnsFd {
  int fd = -1;
  explicit ScopedCarPlayMdnsFd(int f) : fd(f) {}
  ~ScopedCarPlayMdnsFd() { close_carplay_mdns_fd(fd); }
  ScopedCarPlayMdnsFd(const ScopedCarPlayMdnsFd&) = delete;
  ScopedCarPlayMdnsFd& operator=(const ScopedCarPlayMdnsFd&) = delete;
  int release() { return std::exchange(fd, -1); }
};

struct OwnedCarPlayMdnsFd {
  std::atomic<int> fd{-1};
  uint32_t epoch = 0;

  OwnedCarPlayMdnsFd(int f, uint32_t e) : fd(f), epoch(e) {}
  ~OwnedCarPlayMdnsFd() { close_now(); }
  OwnedCarPlayMdnsFd(const OwnedCarPlayMdnsFd&) = delete;
  OwnedCarPlayMdnsFd& operator=(const OwnedCarPlayMdnsFd&) = delete;

  void close_now() {
    int f = fd.exchange(-1, std::memory_order_acq_rel);
    if (f >= 0) close_carplay_mdns_fd(f);
  }
};
std::shared_ptr<OwnedCarPlayMdnsFd> g_carplay_mdns;  // g_meta_lock
std::atomic<bool> g_carplay_mdns_active{false};

void reset_carplay_mdns(bool force_close = false) {
  std::shared_ptr<OwnedCarPlayMdnsFd> old;
  std::vector<int> force_fds;
  {
    std::lock_guard<std::mutex> lock(g_meta_lock);
    old = std::move(g_carplay_mdns);
    g_carplay_mdns_active.store(false, std::memory_order_release);
    if (force_close) {
      if (old) old->fd.exchange(-1, std::memory_order_acq_rel);
      force_fds.swap(g_carplay_mdns_live_fds);
    }
  }
  // On fork/spawn, another parent thread may hold an in-flight socket under
  // construction, a short-lived unicast socket, or a retired shared_ptr; close
  // every tracked auxiliary descriptor immediately in the single-threaded child.
  for (int f : force_fds) {
    if (f >= 0) close(f);
  }
}

bool is_carplay_mdns_unicast(int fd, const wifi::CarPlayLink& link,
                             uint32_t dst_ip, uint16_t dst_port_be) {
  if (strcmp(g_exe_path, "/usr/sbin/mDNSResponder") != 0 || dst_ip != link.peer)
    return false;
  int sock_type = 0;
  socklen_t tlen = sizeof sock_type;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &sock_type, &tlen) != 0 || sock_type != SOCK_DGRAM)
    return false;
  return dst_port_be == htons(5353) || bound_port_be(fd) == htons(5353);
}

enum class CarPlayMdnsOutcome {
  kNotMdns,
  kHandledSend,
  kFallbackReady,
};

CarPlayMdnsOutcome try_send_carplay_mdns(int fd, const Address& dst, std::vector<uint8_t>& control,
                                         iovec* iov, size_t iovcnt, int sflags,
                                         ssize_t* out_ret, int* out_err) {
  if (strcmp(g_exe_path, "/usr/sbin/mDNSResponder") != 0) return CarPlayMdnsOutcome::kNotMdns;
  const auto link = wifi::carplay_link();
  if (!link) {
    if (g_carplay_mdns_active.load(std::memory_order_acquire)) reset_carplay_mdns();
    return CarPlayMdnsOutcome::kNotMdns;
  }
  const uint32_t dst_ip = carplay_ip(dst.storage);
  if (!dst_ip) return CarPlayMdnsOutcome::kNotMdns;
  const uint16_t dst_port_be = carplay_port(dst.storage);

  const bool is_mcast = (dst_port_be == htons(5353) && dst_ip == htonl(0xe00000fb));
  const bool is_ucast = !is_mcast && is_carplay_mdns_unicast(fd, link, dst_ip, dst_port_be);
  if (!is_mcast && !is_ucast) return CarPlayMdnsOutcome::kNotMdns;

  const int display = carplay_host_ifindex(link.local);
  int matched_ifindex = 0;
  int unicast_ttl = 255;

  // Respect explicit non-CarPlay interface/source selection (e.g. lo0) and preserve
  // any guest-supplied per-datagram IP_TTL / IPV6_HOPLIMIT on unicast replies.
  if (!control.empty()) {
    msghdr chk{};
    chk.msg_control = control.data();
    chk.msg_controllen = control.size();
    for (auto* c = CMSG_FIRSTHDR(&chk); c; c = CMSG_NXTHDR(&chk, c)) {
      if (((c->cmsg_level == IPPROTO_IP && c->cmsg_type == IP_TTL) ||
           (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == kLinuxIpv6HopLimit)) &&
          c->cmsg_len >= CMSG_LEN(sizeof(int))) {
        int val = 0;
        memcpy(&val, CMSG_DATA(c), sizeof val);
        if (val > 0 && val <= 255) unicast_ttl = val;
        continue;
      }
      if (c->cmsg_level == IPPROTO_IPV6 && c->cmsg_type == kLinuxIpv6PktInfo) {
        if (c->cmsg_len != CMSG_LEN(sizeof(in6_pktinfo))) {
          *out_err = d::EINVAL_;
          return CarPlayMdnsOutcome::kFallbackReady;
        }
        in6_pktinfo info6{};
        memcpy(&info6, CMSG_DATA(c), sizeof info6);
        if (info6.ipi6_ifindex && static_cast<int>(info6.ipi6_ifindex) != display) {
          *out_err = 0;
          return CarPlayMdnsOutcome::kFallbackReady;
        }
        if (!info6.ipi6_ifindex && !IN6_IS_ADDR_UNSPECIFIED(&info6.ipi6_addr)) {
          uint32_t v4 = 0;
          if (!IN6_IS_ADDR_V4MAPPED(&info6.ipi6_addr)) {
            *out_err = 0;
            return CarPlayMdnsOutcome::kFallbackReady;
          }
          memcpy(&v4, info6.ipi6_addr.s6_addr + 12, 4);
          if (v4 != link.local) {
            *out_err = 0;
            return CarPlayMdnsOutcome::kFallbackReady;
          }
        }
        if (info6.ipi6_ifindex) matched_ifindex = static_cast<int>(info6.ipi6_ifindex);
        continue;
      }
      if (c->cmsg_level != IPPROTO_IP || c->cmsg_type != kLinuxIpPktInfo) continue;
      if (c->cmsg_len != CMSG_LEN(sizeof(in_pktinfo))) {
        *out_err = d::EINVAL_;
        return CarPlayMdnsOutcome::kFallbackReady;
      }
      in_pktinfo info{};
      memcpy(&info, CMSG_DATA(c), sizeof info);
      if (info.ipi_ifindex && info.ipi_ifindex != display) {
        *out_err = 0;
        return CarPlayMdnsOutcome::kFallbackReady;
      }
      if (!info.ipi_ifindex && info.ipi_spec_dst.s_addr && info.ipi_spec_dst.s_addr != link.local) {
        *out_err = 0;
        return CarPlayMdnsOutcome::kFallbackReady;
      }
      if (info.ipi_ifindex) matched_ifindex = info.ipi_ifindex;
    }
  }

  // Carry the originally selected CarPlayLink and matched interface through
  // responder-socket fallback via carplay_mdns() so a vanished/rotated session
  // or an interface that loses its CarPlay address always fails with ENETUNREACH
  // instead of treating the previously matched interface as unrelated.
  auto fallback_responder = [&]() -> CarPlayMdnsOutcome {
    *out_err = carplay_mdns(link, control, /*force_carplay=*/true, matched_ifindex);
    return CarPlayMdnsOutcome::kFallbackReady;
  };

  if (display <= 1) return fallback_responder();

  // Rotate cached sender on epoch transition and pin the active socket via shared_ptr
  // so a concurrent disconnect or rotation cannot close or reuse the fd during sendmsg.
  std::shared_ptr<OwnedCarPlayMdnsFd> stale;
  std::shared_ptr<OwnedCarPlayMdnsFd> held;
  {
    std::lock_guard<std::mutex> lock(g_meta_lock);
    if (g_carplay_mdns && g_carplay_mdns->epoch != link.epoch) {
      stale = std::move(g_carplay_mdns);
      g_carplay_mdns_active.store(false, std::memory_order_release);
    }
    if (is_mcast && g_carplay_mdns && g_carplay_mdns->epoch == link.epoch) {
      held = g_carplay_mdns;
    }
  }
  stale.reset();

  if (is_mcast) {
    if (!held) {
      ScopedCarPlayMdnsFd scoped(open_carplay_mdns_socket());
      if (scoped.fd < 0) return fallback_responder();
      int one = 1;
      (void)setsockopt(scoped.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
      (void)setsockopt(scoped.fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
      if (wifi::bind_carplay_socket(scoped.fd, link) != wifi::BindResult::kConfirmed) {
        return fallback_responder();
      }
      sockaddr_in local{};
      local.sin_family = AF_INET;
      local.sin_addr.s_addr = link.local;
      local.sin_port = htons(5353);
      // RFC 6762 requires mDNS packets to originate from UDP 5353; never fall
      // back to an ephemeral port. Fall back to the responder's own socket instead.
      if (bind(scoped.fd, reinterpret_cast<sockaddr*>(&local), sizeof local) != 0) {
        return fallback_responder();
      }
      ip_mreqn mr{};
      mr.imr_address.s_addr = link.local;
      mr.imr_ifindex = display;
      (void)setsockopt(scoped.fd, IPPROTO_IP, IP_MULTICAST_IF, &mr, sizeof mr);
      int ttl = 255, loop = 1;
      (void)setsockopt(scoped.fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
      (void)setsockopt(scoped.fd, IPPROTO_IP, IP_MULTICAST_LOOP, &loop, sizeof loop);
      sockaddr_in mc{};
      mc.sin_family = AF_INET;
      mc.sin_port = htons(5353);
      mc.sin_addr.s_addr = htonl(0xe00000fb);
      if (connect(scoped.fd, reinterpret_cast<sockaddr*>(&mc), sizeof mc) != 0) {
        return fallback_responder();
      }
      int priv = move_carplay_mdns_to_private_fd(scoped.release());
      auto created = std::make_shared<OwnedCarPlayMdnsFd>(priv, link.epoch);
      std::shared_ptr<OwnedCarPlayMdnsFd> replaced;
      {
        std::lock_guard<std::mutex> lock(g_meta_lock);
        if (wifi::carplay_link() == link) {
          if (!g_carplay_mdns || g_carplay_mdns->epoch != link.epoch) {
            replaced = std::move(g_carplay_mdns);
            g_carplay_mdns = created;
            g_carplay_mdns_active.store(true, std::memory_order_release);
            held = created;
          } else {
            held = g_carplay_mdns;
          }
        }
      }
      replaced.reset();
      if (!held) {
        *out_err = d::err(ENETUNREACH);
        return CarPlayMdnsOutcome::kFallbackReady;
      }
    }
    if (wifi::carplay_link() != link) {
      *out_err = d::err(ENETUNREACH);
      return CarPlayMdnsOutcome::kFallbackReady;
    }
    const int send_fd = held->fd.load(std::memory_order_acquire);
    if (send_fd < 0) return fallback_responder();
    msghdr aux_msg{};
    aux_msg.msg_iov = iov;
    aux_msg.msg_iovlen = iovcnt;
    ssize_t r;
    {
      threads::BlockingGuard bg(!(sflags & MSG_DONTWAIT));
      r = sendmsg(send_fd, &aux_msg, sflags);
    }
    *out_ret = r;
    return CarPlayMdnsOutcome::kHandledSend;
  }

  // Unicast QU/legacy mDNS reply to the negotiated CarPlay IPv4 peer over a short-lived bound socket.
  ScopedCarPlayMdnsFd scoped(open_carplay_mdns_socket());
  if (scoped.fd < 0) return fallback_responder();
  int one = 1;
  (void)setsockopt(scoped.fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  (void)setsockopt(scoped.fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
  // RFC 6762 section 11: default mDNS unicast replies to TTL 255 while preserving
  // any explicit per-datagram IP_TTL control value from the guest.
  (void)setsockopt(scoped.fd, IPPROTO_IP, IP_TTL, &unicast_ttl, sizeof unicast_ttl);
  if (wifi::bind_carplay_socket(scoped.fd, link) != wifi::BindResult::kConfirmed) {
    return fallback_responder();
  }
  sockaddr_in local{};
  local.sin_family = AF_INET;
  local.sin_addr.s_addr = link.local;
  local.sin_port = htons(5353);
  if (bind(scoped.fd, reinterpret_cast<sockaddr*>(&local), sizeof local) != 0) {
    return fallback_responder();
  }
  if (wifi::carplay_link() != link) {
    *out_err = d::err(ENETUNREACH);
    return CarPlayMdnsOutcome::kFallbackReady;
  }
  sockaddr_in target{};
  target.sin_family = AF_INET;
  target.sin_port = dst_port_be;
  target.sin_addr.s_addr = dst_ip;
  msghdr umsg{};
  umsg.msg_name = &target;
  umsg.msg_namelen = sizeof target;
  umsg.msg_iov = iov;
  umsg.msg_iovlen = iovcnt;
  ssize_t r;
  {
    threads::BlockingGuard bg(!(sflags & MSG_DONTWAIT));
    r = sendmsg(scoped.fd, &umsg, sflags);
  }
  *out_ret = r;
  return CarPlayMdnsOutcome::kHandledSend;
}

bool is_carplay_media_daemon(const char* exe) {
  return !strcmp(exe, "/usr/libexec/airplayd") ||
         !strcmp(exe, "/usr/sbin/mediaserverd") ||
         !strcmp(exe, "/usr/libexec/audiomxd");
}

int route_carplay(int fd, const Address& dst, std::vector<uint8_t>* control = nullptr) {
  const auto link = wifi::carplay_link();
  if (!link) {
    if (is_carplay_media_daemon(g_exe_path)) {
      auto meta = socket_meta(fd, false);
      if (meta && meta->carplay.load()) return d::err(ENETUNREACH);
    }
    return 0;
  }
  uint32_t ip = carplay_ip(dst.storage);
  if (ip) {
    const uint16_t port_be = carplay_port(dst.storage);
    const bool is_mdns_mcast = port_be == htons(5353) && ip == htonl(0xe00000fb);
    const bool is_mdns_unicast = !is_mdns_mcast && is_carplay_mdns_unicast(fd, link, ip, port_be);
    if (is_mdns_mcast || is_mdns_unicast) {
      if (control) return carplay_mdns(link, *control);
      if (is_mdns_unicast) return 0;
      in_addr local{link.local};
      return setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &local, sizeof local) ? d::err(errno) : 0;
    }
  }
  if (!is_carplay_media_daemon(g_exe_path)) return 0;
  auto meta = socket_meta(fd, false);
  if (ip != link.peer) return meta && meta->carplay.load() ? d::err(ENETUNREACH) : 0;
  return meta && scope_carplay(fd, *meta, link) ? 0 : d::err(ENETUNREACH);
}

// Keep the negotiated receiver as the only possible source, even before a
// TCP accept or the first datagram on the sender's ephemeral clock socket.
// The filter is on our own IPv4 socket and needs no privileged packet socket,
// but newer kernels refuse it to an app on TCP (see bind_guest).
bool filter_carplay_peer(int fd, uint32_t peer) {
  sock_filter code[] = {
      BPF_STMT(BPF_LD | BPF_W | BPF_ABS, static_cast<uint32_t>(SKF_NET_OFF + 12)),
      BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ntohl(peer), 0, 1),
      BPF_STMT(BPF_RET | BPF_K, UINT32_MAX),
      BPF_STMT(BPF_RET | BPF_K, 0),
  };
  sock_fprog filter{static_cast<unsigned short>(std::size(code)), code};
  return setsockopt(fd, SOL_SOCKET, SO_ATTACH_FILTER, &filter, sizeof filter) == 0;
}

Sys bind_guest(int fd, Address& addr) {
  const auto link = wifi::carplay_link();
  auto ordinary = [&] {
    Sys res = host(bind(fd, addr.ptr(), addr.len));
    if (!res.err && addr.storage.ss_family == AF_UNIX && !lo_routed(addr))
      unix_peer_note_bind(fd, addr);
    return res;
  };
  const bool is_airplay = !strcmp(g_exe_path, "/usr/libexec/airplayd");
  if (!link || (!is_airplay && !is_carplay_media_daemon(g_exe_path))) return ordinary();
  uint16_t req_port_be = 0;
  if (addr.storage.ss_family == AF_INET) {
    auto& a = reinterpret_cast<sockaddr_in&>(addr.storage);
    req_port_be = a.sin_port;
    bool paired = is_airplay && req_port_be != 0 && is_paired_carplay_port(link.epoch, req_port_be);
    if (req_port_be && !paired) return ordinary();
    if (!is_airplay && a.sin_addr.s_addr != link.local) return ordinary();
    if (a.sin_addr.s_addr && a.sin_addr.s_addr != link.local) return ordinary();
    a.sin_addr.s_addr = link.local;
  } else if (addr.storage.ss_family == AF_INET6) {
    auto& a = reinterpret_cast<sockaddr_in6&>(addr.storage);
    req_port_be = a.sin6_port;
    bool paired = is_airplay && req_port_be != 0 && is_paired_carplay_port(link.epoch, req_port_be);
    if (req_port_be && !paired) return ordinary();
    int only = 1;
    socklen_t len = sizeof only;
    if (getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &only, &len)) return ordinary();
    if (only) {
      // Keep native IPv6 sockets off the CarPlay link (preserving single-peer IPv4 isolation),
      // while recording airplayd's ephemeral port so ServerSocketPairOpen's companion IPv4
      // bind(0.0.0.0:port) is recognized and scoped onto the CarPlay link.
      Sys res = ordinary();
      if (!res.err && !req_port_be && is_airplay) record_paired_carplay_port(link.epoch, bound_port_be(fd));
      return res;
    }
    if (!is_airplay && carplay_ip(addr.storage) != link.local) return ordinary();
    if (!IN6_IS_ADDR_UNSPECIFIED(&a.sin6_addr) && carplay_ip(addr.storage) != link.local)
      return ordinary();
    a.sin6_addr = {};
    a.sin6_addr.s6_addr[10] = a.sin6_addr.s6_addr[11] = 0xff;
    memcpy(a.sin6_addr.s6_addr + 12, &link.local, 4);
    a.sin6_scope_id = 0;
  } else {
    return ordinary();
  }
  auto meta = socket_meta(fd, false);
  if (!meta || !scope_carplay(fd, *meta, link)) return Sys::fail(d::err(ENETUNREACH));
  if (!filter_carplay_peer(fd, link.peer)) {
    // A kernel with "tcp: restrict SO_ATTACH_FILTER to priv users" lets no app filter a TCP
    // socket (EPERM). The port is then open to whoever reaches it, and accept_socket turns
    // away all but the peer; a datagram socket has no such check and still needs the filter.
    int e = errno, type = 0;
    socklen_t len = sizeof type;
    if (e != EPERM || getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_STREAM)
      return Sys::fail(d::err(e));
  }
  Sys result = ordinary();
  if (!result.err) {
    meta->carplay_callback.store(true, std::memory_order_release);
    if (!req_port_be && is_airplay) record_paired_carplay_port(link.epoch, bound_port_be(fd));
  }
  return result;
}

bool carplay_callback(int listener, const wifi::CarPlayLink& link,
                      const sockaddr_storage& local, const sockaddr_storage* peer) {
  if (!link || !is_carplay_media_daemon(g_exe_path) || carplay_ip(local) != link.local ||
      (peer && carplay_ip(*peer) != link.peer))
    return false;
  auto meta = socket_meta(listener, false);
  return meta && meta->carplay_callback.load(std::memory_order_acquire) &&
         meta->carplay.load(std::memory_order_acquire) == carplay_scope(link);
}

bool global_ipv6_unreachable(int fd, const sockaddr* sa);

// Preserve ENETUNREACH on failed sends to unreachable global IPv6 destinations without
// probing on the successful fast path.
Sys send_result(int fd, const Address& dst, bool has_dst, bool dgram, long r, size_t size) {
  if (r < 0 && has_dst && !lo_routed(dst)) {
    int saved_errno = errno;
    if ((saved_errno == ENETUNREACH || saved_errno == EHOSTUNREACH ||
         saved_errno == EADDRNOTAVAIL || saved_errno == EACCES) &&
        global_ipv6_unreachable(fd, reinterpret_cast<const sockaddr*>(&dst.storage))) {
      return Sys::fail(d::err(ENETUNREACH));
    }
    errno = saved_errno;
  }
  return lo_sent(dst, dgram, r, size);
}

// Darwin's msghdr has 32-bit vector and control lengths. The iovec array
// itself has the native arm64 layout.
Sys socket_message(int fd, uint64_t addr, int flags, bool receive) {
  struct Header {
    uint64_t name;
    uint32_t name_len;
    iovec* iov;
    int32_t count;
    uint64_t control;
    uint32_t control_len, flags;
  };
  Header h{};
  if (!copy_in(&h, addr, sizeof h)) return Sys::fail(d::EFAULT_);
  if (h.count < 0 || h.count > 1024) return Sys::fail(d::EINVAL_);
  std::vector<iovec> iovs(static_cast<size_t>(h.count));
  if (h.count > 0) {
    uint64_t iov_addr = reinterpret_cast<uint64_t>(h.iov);
    if (!copy_in(iovs.data(), iov_addr, static_cast<size_t>(h.count) * sizeof(iovec)))
      return Sys::fail(d::EFAULT_);
    for (int32_t i = 0; i < h.count; ++i) {
      uint64_t base = reinterpret_cast<uint64_t>(iovs[i].iov_base);
      if (iovs[i].iov_len && !vm::range_in_guest(base, iovs[i].iov_len))
        return Sys::fail(d::EFAULT_);
    }
  }
  msghdr msg{};
  msg.msg_iov = iovs.empty() ? nullptr : iovs.data();
  msg.msg_iovlen = h.count;
  Address peer;
  if (h.name) {
    if (receive) {
      if (!vm::range_in_guest(h.name, std::min(h.name_len, kAddressMax))) return Sys::fail(d::EFAULT_);
    } else if (int e = peer.read(h.name, h.name_len)) {
      return Sys::fail(e);
    } else {
      bool done;
      if (int e2 = lo_route(fd, peer, false, &done)) return Sys::fail(e2);
    }
    msg.msg_name = peer.ptr();
    msg.msg_namelen = peer.len;
  }
  std::vector<uint8_t> control;
  if (!receive) {
    if (net_ctl_fd(fd)) {
      std::vector<uint8_t> flat;
      for (int32_t i = 0; i < h.count; ++i) {
        if (iovs[i].iov_len > 65536 - flat.size()) return Sys::fail(d::EINVAL_);
        if (iovs[i].iov_len) {
          size_t old_sz = flat.size();
          flat.resize(old_sz + iovs[i].iov_len);
          if (!copy_in(flat.data() + old_sz, reinterpret_cast<uint64_t>(iovs[i].iov_base), iovs[i].iov_len))
            return Sys::fail(d::EFAULT_);
        }
      }
      return net_ctl_write(fd, flat.data(), flat.size());
    }
    if (is_icmp_v4_fd(fd)) {
      if (h.control && h.control_len) {
        if (int e = control_to_host(fd, h.control, h.control_len, control)) return Sys::fail(e);
      }
      std::vector<uint8_t> flat;
      for (int32_t i = 0; i < h.count; ++i) {
        if (iovs[i].iov_len > 65536 - flat.size()) return Sys::fail(d::EINVAL_);
        if (iovs[i].iov_len) {
          size_t old_sz = flat.size();
          flat.resize(old_sz + iovs[i].iov_len);
          if (!copy_in(flat.data() + old_sz, reinterpret_cast<uint64_t>(iovs[i].iov_base), iovs[i].iov_len))
            return Sys::fail(d::EFAULT_);
        }
      }
      int sflags = flags | MSG_NOSIGNAL;
      ssize_t sr;
      {
        threads::BlockingGuard bg(!(sflags & MSG_DONTWAIT) && threads::fd_may_block(fd));
        sr = icmp_send_packet(fd, flat.data(), flat.size(), sflags,
                              h.name ? peer.ptr() : nullptr, h.name ? peer.len : 0, &control);
      }
      return host(sr);
    }
    if (is_icmp_v6_fd(fd)) {
      uint8_t hdr8[8] = {};
      size_t got = 0;
      for (int32_t i = 0; i < h.count && got < 8; ++i) {
        size_t take = std::min<size_t>(8 - got, iovs[i].iov_len);
        if (take) {
          if (!copy_in(hdr8 + got, reinterpret_cast<uint64_t>(iovs[i].iov_base), take))
            return Sys::fail(d::EFAULT_);
          got += take;
        }
      }
      icmp6_note_send(fd, hdr8, got, h.name ? peer.ptr() : nullptr, h.name ? peer.len : 0);
    }
    bool dgram = local_dgram(fd);
    bool lo_udp = lo_routed(peer) || (dgram && lo_bound_port(fd) >= 0);
    // Datagram sendmsg() checks the host IPv6 route synchronously; skip the per-packet
    // global_ipv6_unreachable() probe socket so UDP/QUIC sends avoid 4 extra syscalls.
    std::vector<RightsSlot> rights_slots;
    if (h.control && h.control_len && !lo_udp) {
      if (int e = control_to_host(fd, h.control, h.control_len, control, &rights_slots))
        return Sys::fail(e);
    }
    const SocketSendMode send_mode = prepare_socket_send(fd, flags, dgram);
    size_t size = 0;
    for (int32_t i = 0; i < h.count; ++i) size += iovs[i].iov_len;
    if (h.name && !lo_udp && !dgram) {
      ssize_t mdns_r = -1;
      int mdns_e = 0;
      auto mdns_out = try_send_carplay_mdns(fd, peer, control, iovs.data(),
                                            static_cast<size_t>(h.count), send_mode.host_flags,
                                            &mdns_r, &mdns_e);
      if (mdns_out == CarPlayMdnsOutcome::kHandledSend) {
        finish_socket_epipe(send_mode, mdns_r);
        return send_result(fd, peer, true, false, mdns_r, size);
      }
      if (mdns_out == CarPlayMdnsOutcome::kFallbackReady) {
        if (mdns_e) return Sys::fail(mdns_e);
      } else if (int e = route_carplay(fd, peer, &control)) {
        return Sys::fail(e);
      }
    }
    bool is_stream = false;
    bool is_dgram_sock = false;
    bool is_unix_sock = false;
    if (!rights_slots.empty()) {
      int dom = 0, stype = 0;
      socklen_t dlen = sizeof dom, slen = sizeof stype;
      is_unix_sock = (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &dlen) == 0 && dom == AF_UNIX);
      if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) == 0) {
        is_stream = (stype == SOCK_STREAM);
        is_dgram_sock = (stype == SOCK_DGRAM);
      }
    }
    UnixRightsGuard rights_guard(fd, control, rights_slots, is_unix_sock, is_dgram_sock,
                                 h.name != 0, peer);
    if (rights_guard.err) return Sys::fail(rights_guard.err);
    msg.msg_control = control.empty() ? nullptr : control.data();
    msg.msg_controllen = control.size();
    long r;
    {
      threads::BlockingGuard bg(send_mode.may_block);
      r = sendmsg(fd, &msg, send_mode.host_flags);
      if (r < 0 && !h.name && net_lo_reconnect(fd)) r = sendmsg(fd, &msg, send_mode.host_flags);
    }
    if (is_unix_sock && r >= 0 && (r > 0 || !is_stream)) rights_guard.commit();
    finish_socket_epipe(send_mode, r);
    return send_result(fd, peer, h.name != 0, dgram, r, size);
  }
  if (is_icmp_v4_fd(fd)) {
    size_t total_cap = 0;
    for (int32_t i = 0; i < h.count; ++i) total_cap += iovs[i].iov_len;
    std::vector<uint8_t> flat(std::min<size_t>(total_cap, 65536u));
    sockaddr_storage icmp_peer{};
    socklen_t icmp_peer_len = 0;
    bool icmp_trunc = false;
    ssize_t ir;
    {
      threads::BlockingGuard bg(!(flags & MSG_DONTWAIT) && threads::fd_may_block(fd));
      ir = icmp_recv_packet(fd, flat.empty() ? nullptr : flat.data(), flat.size(), flags,
                            &icmp_peer, &icmp_peer_len, &icmp_trunc);
    }
    if (ir < 0) return Sys::fail(d::err(errno));
    size_t rem = static_cast<size_t>(ir), off = 0;
    for (int32_t i = 0; i < h.count && rem > 0; ++i) {
      if (!iovs[i].iov_len) continue;
      uint64_t base = reinterpret_cast<uint64_t>(iovs[i].iov_base);
      size_t chunk = std::min(rem, iovs[i].iov_len);
      if (!copy_out(base, flat.data() + off, chunk)) {
        memobj::prepare_write(base, chunk);
        if (!copy_out(base, flat.data() + off, chunk)) return Sys::fail(d::EFAULT_);
      }
      off += chunk;
      rem -= chunk;
    }
    if (h.name && icmp_peer_len > 0) {
      memcpy(&peer.storage, &icmp_peer, icmp_peer_len);
      peer.len = icmp_peer_len;
      if (!peer.write(h.name, &h.name_len)) return Sys::fail(d::EFAULT_);
    }
    h.control_len = 0;
    h.flags = icmp_trunc ? 0x10u : 0u;  // Darwin MSG_TRUNC (0x10)
    if (!copy_out(addr, &h, sizeof h)) return Sys::fail(d::EFAULT_);
    return Sys::ok(off);
  }
  uint32_t control_room = h.control ? h.control_len : 0;
  if (control_room && !vm::range_in_guest(h.control, control_room)) return Sys::fail(d::EFAULT_);
  // Always supply a full SCM_MAX_FD staging buffer on AF_UNIX sockets (even when control_room
  // is 0 or small) so Linux never silently drops SCM_RIGHTS descriptors before we can release
  // their UnixPeerTable in-flight refs.
  bool unix_rx_ctrl = false;
  if (control_room) {
    int dom = 0;
    socklen_t dlen = sizeof dom;
    unix_rx_ctrl = (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &dlen) == 0 && dom == AF_UNIX);
  } else {
    unix_rx_ctrl = unix_fd_can_receive_rights(fd);
  }
  if (control_room || unix_rx_ctrl) {
    uint32_t fds = unix_rx_ctrl ? kMaxPassedFds : std::min(kMaxPassedFds, control_room / 4);
    control.assign(std::max<size_t>(256u, CMSG_SPACE(fds * sizeof(int))), 0);
    msg.msg_control = control.data();
    msg.msg_controllen = control.size();
  }
  const bool icmp6_rx = is_icmp_v6_fd(fd);
  if (icmp6_rx && !h.name) {
    msg.msg_name = peer.ptr();
    msg.msg_namelen = peer.len;
  }
  ssize_t r;
  {
    threads::BlockingGuard bg(!(flags & MSG_DONTWAIT) && threads::fd_may_block(fd));
    r = recvmsg(fd, &msg, flags);
    if (r < 0 && errno == EFAULT) {
      bool prepared = false;
      for (int32_t i = 0; i < h.count; ++i) {
        if (iovs[i].iov_len &&
            memobj::prepare_write(reinterpret_cast<uint64_t>(iovs[i].iov_base), iovs[i].iov_len))
          prepared = true;
      }
      if (prepared) r = recvmsg(fd, &msg, flags);
    }
  }
  if (r < 0) return Sys::fail(d::err(errno));
  if (r >= 8 && icmp6_rx) {
    uint8_t hdr8[8] = {};
    size_t got = 0;
    for (int32_t i = 0; i < h.count && got < 8; ++i) {
      size_t take = std::min<size_t>(8 - got, iovs[i].iov_len);
      if (take && copy_in(hdr8 + got, reinterpret_cast<uint64_t>(iovs[i].iov_base), take))
        got += take;
    }
    if (got == 8) {
      icmp6_fixup_reply_header(fd, hdr8, msg.msg_namelen ? peer.ptr() : nullptr,
                               msg.msg_namelen, flags);
      size_t put = 0;
      for (int32_t i = 0; i < h.count && put < 8; ++i) {
        size_t take = std::min<size_t>(8 - put, iovs[i].iov_len);
        if (take) {
          (void)copy_out(reinterpret_cast<uint64_t>(iovs[i].iov_base), hdr8 + put, take);
          put += take;
        }
      }
    }
  }
  const bool peek = (flags & MSG_PEEK) != 0;
  auto close_raw_rights = [&] { return close_raw_rights_msg(fd, msg, peek); };
  if (h.name) {
    peer.len = msg.msg_namelen;
    if (!peer.write(h.name, &h.name_len)) {
      close_raw_rights();
      return Sys::fail(d::EFAULT_);
    }
  }
  bool truncated = false;
  std::vector<int> received_fds;
  auto cleanup_received = [&] {
    for (int rfd : received_fds) {
      meta_close_unix(rfd);
      close(rfd);
    }
  };
  if (control_room) {
    uint32_t stage_cap = std::min<uint32_t>(control_room, 65536u);
    std::vector<uint8_t> guest_ctrl(stage_cap, 0);
    uint32_t cwritten =
        control_to_guest(fd, msg, guest_ctrl.data(), stage_cap, &truncated, &received_fds, peek);
    if (cwritten && !copy_out(h.control, guest_ctrl.data(), cwritten)) {
      cleanup_received();
      return Sys::fail(d::EFAULT_);
    }
    h.control_len = cwritten;
  } else {
    if (unix_rx_ctrl && close_raw_rights()) truncated = true;
    h.control_len = 0;
  }
  h.flags = ((msg.msg_flags & MSG_OOB) ? 0x1u : 0u) |
            ((msg.msg_flags & MSG_EOR) ? 0x8u : 0u) |
            ((msg.msg_flags & MSG_TRUNC) ? 0x10u : 0u) |
            (truncated ? 0x20u : 0u);
  if (!copy_out(addr, &h, sizeof h)) {
    cleanup_received();
    return Sys::fail(d::EFAULT_);
  }
  return Sys::ok(r);
}

Sys open_socket(int domain, int type, int protocol) {
  if (domain == 2 && (type == SOCK_DGRAM || type == SOCK_RAW) && protocol == IPPROTO_ICMP) {
    int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP);
    if (fd >= 0) {
      int one = 1;
      setsockopt(fd, IPPROTO_IP, IP_RECVTTL, &one, sizeof one);
      setsockopt(fd, IPPROTO_IP, IP_RECVERR, &one, sizeof one);
      set_inert_ctl(fd, false);
      set_local_dgram(fd, false);
      if (auto m = meta_install_fresh(fd, true))
        m->is_icmp_v4.store(true, std::memory_order_release);
    }
    return host(fd);
  }
  if (domain == 30 && (type == SOCK_DGRAM || type == SOCK_RAW) && protocol == IPPROTO_ICMPV6) {
    int fd = socket(AF_INET6, SOCK_DGRAM, IPPROTO_ICMPV6);
    if (fd >= 0) {
      set_inert_ctl(fd, false);
      set_local_dgram(fd, false);
      if (auto m = meta_install_fresh(fd, true))
        m->is_icmp_v6.store(true, std::memory_order_release);
    }
    return host(fd);
  }
  if (domain == 2 || domain == 30) {
    if ((type != SOCK_STREAM && type != SOCK_DGRAM) ||
        (protocol && protocol != IPPROTO_TCP && protocol != IPPROTO_UDP))
      return Sys::fail(d::EPROTONOSUPPORT_);
    int fd = socket(domain == 2 ? AF_INET : AF_INET6, type, protocol);
    if (fd >= 0) {
      set_inert_ctl(fd, false);
      set_local_dgram(fd, false);
      meta_install_fresh(fd, true);
      if (type == SOCK_STREAM) set_tcp_unconnected(fd, true);
    }
    if (fd >= 0 && type == SOCK_STREAM) kevent::socket_waiting(fd);
    return host(fd);
  }
  // AF_MULTIPATH: MPTCP, which assistantd's Siri server connection insists on (it never falls
  // back to TCP). One TCP subflow is all the host gives: a dual-stack socket, as the
  // destination's family is known only at connectx, which maps an IPv4 one into IPv6.
  if (domain == 39) {
    if (type != SOCK_STREAM) return Sys::fail(d::err(EPROTOTYPE));
    if (protocol && protocol != IPPROTO_TCP) return Sys::fail(d::EPROTONOSUPPORT_);
    int fd = socket(AF_INET6, SOCK_STREAM, 0);
    if (fd < 0) return host(fd);
    int off = 0;
    setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof off);
    set_inert_ctl(fd, false);
    if (auto m = meta_install_fresh(fd, true)) m->multipath.store(true, std::memory_order_release);
    set_tcp_unconnected(fd, true);
    kevent::socket_waiting(fd);
    return Sys::ok(fd);
  }
  // Local sockets: their addresses are paths under the root (Address).
  if (domain == 1) {
    if (type != SOCK_STREAM && type != SOCK_DGRAM && type != SOCK_SEQPACKET)
      return Sys::fail(d::err(EPROTOTYPE));
    if (protocol) return Sys::fail(d::EPROTONOSUPPORT_);
    int fd = socket(AF_UNIX, type, 0);
    if (fd >= 0) {
      set_inert_ctl(fd, false);
      set_local_dgram(fd, type == SOCK_DGRAM);
      meta_install_fresh(fd, false);
      set_unix_carrier(fd, true);
    }
    if (fd >= 0 && type != SOCK_DGRAM) kevent::socket_waiting(fd);
    return host(fd);
  }
  if (domain == 17) return open_route_socket(type);  // Darwin PF_ROUTE
  // PF_SYSTEM: configd needs an event socket even when no events arrive.
  if (domain == 32 && protocol == 1) {
    if (wifi::enabled()) {
      int fd = wifi::open_kev_socket();
      if (fd >= 0) {
        set_inert_ctl(fd, false);
        set_local_dgram(fd, true);
        if (auto m = meta_install_fresh(fd, true)) m->is_pf_system.store(true, std::memory_order_release);
        return Sys::ok(fd);
      }
    }
    int fd = eventfd(0, EFD_NONBLOCK);
    if (fd >= 0) {
      set_inert_ctl(fd, false);
      set_local_dgram(fd, false);
      meta_install_fresh(fd, false);
    }
    return host(fd);
  }
  if (domain == 32 && protocol == 2) {
    // Keep the other end of the inert kernel control socket outside the guest's fd range.
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM, 0, pair)) return Sys::fail(d::err(errno));
    int keep = fcntl(pair[1], F_DUPFD_CLOEXEC, 900);
    close(pair[1]);
    if (keep < 0) { close(pair[0]); return Sys::fail(d::EMFILE_); }
    set_inert_ctl(pair[0], true);
    set_local_dgram(pair[0], true);
    if (auto m = meta_install_fresh(pair[0], true)) m->is_pf_system.store(true, std::memory_order_release);
    ctl_register(pair[0], keep);
    kevent::socket_waiting(pair[0]);
    return Sys::ok(pair[0]);
  }
  ILOG(kMissing, "socket domain %d type %d protocol %d (%s)", domain, type, protocol, g_exe_path);
  return Sys::fail(d::EAFNOSUPPORT_);
}

// Whether a connection's peer is this device itself: 127.0.0.0/8, ::1, or the former mapped
// into IPv6.
bool loopback(const sockaddr_storage& ss) {
  if (ss.ss_family == AF_INET)
    return (ntohl(reinterpret_cast<const sockaddr_in&>(ss).sin_addr.s_addr) >> 24) == 127;
  if (ss.ss_family == AF_INET6) {
    const in6_addr& a6 = reinterpret_cast<const sockaddr_in6&>(ss).sin6_addr;
    return IN6_IS_ADDR_LOOPBACK(&a6) || (IN6_IS_ADDR_V4MAPPED(&a6) && a6.s6_addr[12] == 127);
  }
  return true;  // not an Internet socket: nothing arrives from outside
}

// Except for a session-bound AirPlay callback, take only local connections. The firmware's launchd
// listens for lockdownd (62078) and remote pairing on every interface; on the Android device
// that would put them on its Wi-Fi. Bound to the loopback interface where the host allows it
// (unprivileged since Linux 5.7), so that nothing from outside is even queued; accept_socket
// turns away what arrives where it does not.
Sys listen_socket(int fd, int backlog) {
  int domain = 0;
  socklen_t len = sizeof domain;
  if (auto link = wifi::carplay_link(); link && is_carplay_media_daemon(g_exe_path)) {
    Address local;
    if (!getsockname(fd, local.ptr(), &local.len) &&
        (local.storage.ss_family == AF_INET || local.storage.ss_family == AF_INET6)) {
      uint16_t port_be = local.storage.ss_family == AF_INET
                             ? reinterpret_cast<const sockaddr_in&>(local.storage).sin_port
                             : reinterpret_cast<const sockaddr_in6&>(local.storage).sin6_port;
      // A listen with no explicit bind also requests an ephemeral port.
      if (!port_be) {
        Sys bound = bind_guest(fd, local);
        if (bound.err) return bound;
        local.len = sizeof local.storage;
        (void)getsockname(fd, local.ptr(), &local.len);
      }
      if (carplay_callback(fd, link, local.storage, nullptr)) return host(listen(fd, backlog));
    }
  }
  if (!getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) && (domain == AF_INET || domain == AF_INET6) &&
      setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3) != 0)
    ILOG(kMissing, "listen fd %d: not bound to the loopback interface (%s)", fd, strerror(errno));
  Sys result = host(listen(fd, backlog));
  if (!result.err) unix_peer_note_listen(fd);
  return result;
}

// (fd, sockaddr* peer, socklen_t* len)
Sys accept_socket(int fd, uint64_t dst, uint64_t len) {
  if (dst) {
    uint32_t cap = 0;
    if (!copy_in(&cap, len, sizeof cap) || !vm::range_in_guest(dst, std::min(cap, kAddressMax)))
      return Sys::fail(d::EFAULT_);
  }
  Address peer;
  int conn = -1;
  bool unix_tracked = false;
  bool need_nonblock_fixup = true;
  uint32_t accept_lidx = 0;
  if (!is_pf_system_fd(fd) && !net_route_fd(fd) && lo_bound_port(fd) < 0) {
    if (auto lmeta = socket_meta(fd, false)) {
      const uint32_t bidx = lmeta->unix_bound_idx.load(std::memory_order_relaxed);
      const uint64_t bseq = lmeta->unix_bound_seq.load(std::memory_order_acquire);
      if (bidx && bidx <= UnixPeerTable::kMaxBound && bseq) {
        int listening = 0;
        socklen_t llen = sizeof listening;
        if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &llen) == 0 && listening)
          accept_lidx = bidx;
      }
    }
  }
  if (accept_lidx) {
    if (UnixPeerTable* tbl = unix_peers()) {
      timeval rcv_to{};
      socklen_t rcv_len = sizeof rcv_to;
      const bool has_timeout =
          (getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rcv_to, &rcv_len) == 0 &&
           (rcv_to.tv_sec > 0 || rcv_to.tv_usec > 0));
      timespec deadline{};
      if (has_timeout) {
        clock_gettime(CLOCK_MONOTONIC, &deadline);
        deadline.tv_sec += rcv_to.tv_sec;
        deadline.tv_nsec += static_cast<long>(rcv_to.tv_usec) * 1000L;
        if (deadline.tv_nsec >= 1000000000L) {
          deadline.tv_sec += 1;
          deadline.tv_nsec -= 1000000000L;
        }
      }
      // Preserve FIFO dequeue order from host accept4() through unix_peer_note_accept()
      // across all threads and processes sharing this listener, without ever holding
      // bound_accept_locks across a blocking wait or accept4().
      for (;;) {
        int lfl = -1;
        {
          StatusLockGuard status_hold;
          lfl = fcntl(fd, F_GETFL);
        }
        const bool nonblock = (lfl >= 0 && (lfl & O_NONBLOCK) != 0);
        if (!nonblock) {
          int wait_ms = -1;
          if (has_timeout) {
            timespec now{};
            clock_gettime(CLOCK_MONOTONIC, &now);
            const int64_t rem_ns =
                static_cast<int64_t>(deadline.tv_sec - now.tv_sec) * 1000000000LL +
                (deadline.tv_nsec - now.tv_nsec);
            if (rem_ns <= 0) return Sys::fail(d::EAGAIN_);
            wait_ms = static_cast<int>(
                std::min<int64_t>((rem_ns + 999999LL) / 1000000LL, INT_MAX));
          }
          pollfd pfd{fd, POLLIN, 0};
          int pr;
          {
            threads::BlockingGuard bg(threads::fd_may_block(fd));
            pr = poll(&pfd, 1, wait_ms);
          }
          if (pr < 0) return Sys::fail(d::err(errno));
          if (pr == 0) return Sys::fail(d::EAGAIN_);
        }
        peer.len = sizeof peer.storage;
        int accept_err = 0;
        bool last_was_nonblock = nonblock;
        {
          shm::Hold accept_hold(tbl->bound_accept_locks[accept_lidx - 1]);
          bool skip_empty = false;
          if (!nonblock) {
            pollfd ready_pfd{fd, POLLIN, 0};
            if (poll(&ready_pfd, 1, 0) == 0) {
              StatusLockGuard status_hold;
              const int cur_fl = fcntl(fd, F_GETFL);
              if (cur_fl >= 0) last_was_nonblock = (cur_fl & O_NONBLOCK) != 0;
              accept_err = EAGAIN;
              skip_empty = true;
            }
          }
          if (!skip_empty) {
            // SOCK_NONBLOCK in accept4() applies only to conn, not to fd (Linux do_accept
            // checks fd's O_NONBLOCK). Toggle O_NONBLOCK on fd under g_status_lock so
            // accept4() can never block while holding bound_accept_locks and concurrent
            // F_SETFL/FIONBIO/F_GETFL cannot clear or observe the transient flag.
            int orig_fl = -1;
            bool toggled_nb = false;
            bool fl_failed = false;
            {
              StatusLockGuard status_hold;
              orig_fl = fcntl(fd, F_GETFL);
              if (orig_fl < 0) {
                accept_err = errno;
                fl_failed = true;
              } else {
                last_was_nonblock = (orig_fl & O_NONBLOCK) != 0;
                if (!last_was_nonblock) {
                  if (fcntl(fd, F_SETFL, orig_fl | O_NONBLOCK) < 0) {
                    accept_err = errno;
                    fl_failed = true;
                  } else {
                    toggled_nb = true;
                  }
                }
              }
              if (!fl_failed) {
                conn = accept4(fd, peer.ptr(), &peer.len, SOCK_NONBLOCK);
                if (conn < 0) accept_err = errno;
              }
              if (toggled_nb) (void)fcntl(fd, F_SETFL, orig_fl);
            }
            if (conn >= 0) {
              unix_tracked = true;
              set_inert_ctl(conn, false);
              set_local_dgram(conn, false);
              meta_install_fresh(conn,
                                 peer.storage.ss_family == AF_INET ||
                                     peer.storage.ss_family == AF_INET6);
              if (peer.storage.ss_family == AF_UNIX && !is_pf_system_fd(fd) &&
                  !net_route_fd(fd) && lo_bound_port(fd) < 0) {
                set_unix_carrier(conn, true);
                unix_peer_note_accept(fd, conn);
              }
            }
          }
        }
        if (conn < 0) {
          if ((accept_err == EAGAIN || accept_err == EWOULDBLOCK) && !last_was_nonblock) continue;
          return Sys::fail(d::err(accept_err));
        }
        need_nonblock_fixup = false;
        int after_lfl = -1;
        {
          StatusLockGuard status_hold;
          after_lfl = fcntl(fd, F_GETFL);
        }
        const bool inherit_nonblock =
            (after_lfl >= 0) ? ((after_lfl & O_NONBLOCK) != 0) : last_was_nonblock;
        if (!inherit_nonblock) {
          const int cfl = fcntl(conn, F_GETFL);
          if (cfl >= 0 && (cfl & O_NONBLOCK)) fcntl(conn, F_SETFL, cfl & ~O_NONBLOCK);
        }
        break;
      }
    }
  }
  if (conn < 0) {
    conn = accept(fd, peer.ptr(), &peer.len);
    if (conn < 0) return Sys::fail(d::err(errno));
  }
  // Through the loopback interface everything is the device's own, whatever address it used.
  char dev[16] = {};
  socklen_t dev_len = sizeof dev;
  bool local = !getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev, &dev_len) && !strcmp(dev, "lo");
  auto meta = socket_meta(fd, false);
  auto accepted = unix_tracked
                      ? socket_meta(conn, false)
                      : meta_install_fresh(conn, peer.storage.ss_family == AF_INET ||
                                                     peer.storage.ss_family == AF_INET6);
  if (accepted) accepted->connect_attempted.store(true, std::memory_order_release);
  auto close_rejected = [&] {
    if (unix_tracked) meta_close_unix(conn);
    else meta_close(conn);
    close(conn);
  };
  if ((meta && meta->carplay_callback.load()) || (!local && !loopback(peer.storage))) {
    Address here;
    const auto link = wifi::carplay_link();
    if (!accepted || getsockname(conn, here.ptr(), &here.len) ||
        !carplay_callback(fd, link, here.storage, &peer.storage) ||
        !wifi::watch_carplay_socket(conn, link)) {
      close_rejected();
      return Sys::fail(d::err(ECONNABORTED));
    }
    // An accepted socket shares the listener's session, not its right to listen.
    accepted->carplay.store(carplay_scope(link), std::memory_order_release);
  }
  if (dst && !peer.write_guest(dst, len)) {
    close_rejected();
    return Sys::fail(d::EFAULT_);
  }
  if (!unix_tracked) {
    set_inert_ctl(conn, false);
    set_local_dgram(conn, false);
    if (peer.storage.ss_family == AF_UNIX && !is_pf_system_fd(fd) && !net_route_fd(fd) &&
        lo_bound_port(fd) < 0) {
      set_unix_carrier(conn, true);
      unix_peer_note_accept(fd, conn);
    }
  }
  tcp_endpoints::connected(conn);
  // Darwin's new socket inherits the listener's O_NONBLOCK and SO_NOSIGPIPE (O_NOATIME);
  // Linux's starts without either. For tracked AF_UNIX listeners, O_NONBLOCK was already
  // matched during accept4(); inherit O_NOATIME unconditionally and O_NONBLOCK when needed.
  int flags = fcntl(fd, F_GETFL);
  const int mask = (need_nonblock_fixup ? O_NONBLOCK : 0) | O_NOATIME;
  const int inherit = flags >= 0 ? (flags & mask) : 0;
  if (inherit) {
    int cflags = fcntl(conn, F_GETFL);
    if (cflags >= 0) fcntl(conn, F_SETFL, cflags | inherit);
  }
  return Sys::ok(static_cast<uint64_t>(conn));
}

bool global_ipv6_unreachable(int fd, const sockaddr* sa) {
  if (fd < 0 || !sa || sa->sa_family != AF_INET6) return false;
  int dom = 0;
  socklen_t dom_len = sizeof dom;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &dom_len) != 0 || dom != AF_INET6)
    return false;
  const auto* s6 = reinterpret_cast<const sockaddr_in6*>(sa);
  const in6_addr& a6 = s6->sin6_addr;
  if (IN6_IS_ADDR_LOOPBACK(&a6) || IN6_IS_ADDR_UNSPECIFIED(&a6) || IN6_IS_ADDR_V4MAPPED(&a6))
    return false;
  if (a6.s6_addr[0] == 0xff) return false;                                     // multicast ff00::/8
  if (a6.s6_addr[0] == 0xfe && (a6.s6_addr[1] & 0xc0) == 0x80) return false;  // link-local fe80::/10
  if ((a6.s6_addr[0] & 0xfe) == 0xfc) return false;                            // ULA fc00::/7
  int p = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (p < 0) return errno == EAFNOSUPPORT || errno == EPROTONOSUPPORT;
  sockaddr_in6 probe = *s6;
  if (!probe.sin6_port) probe.sin6_port = htons(443);
  bool bad = connect(p, reinterpret_cast<const sockaddr*>(&probe), sizeof probe) < 0 &&
             (errno == ENETUNREACH || errno == EHOSTUNREACH || errno == EADDRNOTAVAIL || errno == EACCES);
  close(p);
  return bad;
}

Sys connect_socket(int fd, Address& dst) {
  const bool guest_unix_dgram =
      !lo_routed(dst) && local_dgram(fd) && !is_pf_system_fd(fd) && !net_route_fd(fd) &&
      lo_bound_port(fd) < 0;
  // XNU unp_connect disconnects an existing SOCK_DGRAM peer and fails with EAFNOSUPPORT
  // on mismatched address families (Linux returns EINVAL for AF_UNIX + AF_INET).
  if (guest_unix_dgram && dst.storage.ss_family != AF_UNIX && dst.storage.ss_family != AF_UNSPEC) {
    unix_peer_disconnect_dgram_host(fd);
    kevent::socket_ready(fd);
    return Sys::fail(d::EAFNOSUPPORT_);
  }
  if (int e = route_carplay(fd, dst)) {
    kevent::socket_ready(fd);
    return Sys::fail(e);
  }
  if (!lo_routed(dst) && global_ipv6_unreachable(fd, dst.ptr())) {
    kevent::socket_ready(fd);
    return Sys::fail(d::err(ENETUNREACH));
  }
  const bool guest_unix_stream =
      !guest_unix_dgram && dst.storage.ss_family == AF_UNIX && !lo_routed(dst) &&
      !is_pf_system_fd(fd) && !net_route_fd(fd) && lo_bound_port(fd) < 0;
  int unix_stype = 0;
  StreamTarget stream_target{};
  if (guest_unix_stream) {
    socklen_t slen = sizeof unix_stype;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &unix_stype, &slen) == 0 && unix_stype == SOCK_STREAM)
      stream_target = unix_peer_lookup_stream_target(fd, dst);
  }
  ConnOrderGuard order_guard(fd, stream_target.bound_seq);
  if (order_guard.error) {
    kevent::socket_ready(fd);
    return Sys::fail(order_guard.error);
  }
  PendingStreamTag pending_tag{};
  if (stream_target.bound_seq) pending_tag = unix_peer_begin_stream_connect(fd, stream_target);
  DgramConnectGuard dgram_guard(guest_unix_dgram ? fd : -1);
  DgramBefore dgram_before{};
  if (guest_unix_dgram && dst.storage.ss_family == AF_UNIX)
    dgram_before = unix_peer_begin_dgram_connect(dst);
  Sys result;
  int connect_err = 0;
  {
    threads::BlockingGuard bg(threads::fd_may_block(fd));
    int rc = connect(fd, dst.ptr(), dst.len);
    if (rc < 0) connect_err = errno;
    result = rc < 0 ? Sys::fail(d::err(connect_err)) : Sys::ok();
  }
  if (pending_tag.seq) {
    unix_peer_finish_stream_connect(fd, dst, pending_tag,
                                    !result.err || result.err == d::EINPROGRESS_);
  } else if (guest_unix_dgram) {
    unix_peer_finish_dgram_connect(fd, dst, dgram_before, !result.err);
  }
  const bool inet = dst.storage.ss_family == AF_INET || dst.storage.ss_family == AF_INET6;
  if (!result.err || result.err == d::EINPROGRESS_) {
    set_tcp_unconnected(fd, false);
    if (auto meta = socket_meta(fd, inet))
      meta->connect_attempted.store(true, std::memory_order_release);
    tcp_endpoints::connected(fd);
    kevent::socket_connecting(fd);
  } else {
    // Only errors where a TCP connection was actually initiated/refused/reset enter
    // SS_CANTSENDMORE on XNU. Synchronous no-route failures (EHOSTUNREACH/ENETUNREACH
    // with 0 segments sent) keep the socket unconnected (ENOTCONN, no SIGPIPE); any
    // async unreachability after a SYN is already distinguished by tcpi_segs_out > 0.
    if (connect_err == ECONNREFUSED || connect_err == ETIMEDOUT ||
        connect_err == ECONNRESET || connect_err == EISCONN) {
      set_tcp_unconnected(fd, false);
      if (auto meta = socket_meta(fd, inet))
        meta->connect_attempted.store(true, std::memory_order_release);
    }
    kevent::socket_ready(fd);
  }
  return result;
}

// XNU truncates a socket option to the caller's buffer, including a zero-length
// request. Use copyout for both objects: neither pointer need be aligned or writable.
template <typename T>
Sys option_result(const uint64_t* a, const T& value, socklen_t n) {
  n = std::min<socklen_t>(n, sizeof value);
  if ((n && !copy_out(a[3], &value, n)) || !copy_out(a[4], &n, sizeof n)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

template <typename T>
Sys option_result(const uint64_t* a, const T& value) {
  socklen_t n = 0;
  if (a[3] && !copy_in(&n, a[4], sizeof n)) return Sys::fail(d::EFAULT_);
  return option_result(a, value, n);
}

// XNU getsockopt / sogetoptlock: read the length before consuming SO_ERROR,
// even though the value copyout may be short, empty or fail. Translate the
// full host errno before returning its requested prefix.
Sys socket_error(int fd, const uint64_t* a) {
  socklen_t n = 0;
  if (a[3] && !copy_in(&n, a[4], sizeof n)) return Sys::fail(d::EFAULT_);
  int value = 0;
  socklen_t size = sizeof value;
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &size)) return Sys::fail(d::err(errno));
  if (!value) tcp_endpoints::connected(fd);
  return option_result(a, value ? d::err(value) : 0, n);
}

// SO_NREAD counts the first datagram or all readable stream bytes. Like SO_NWRITE
// it must leave both the data and any pending connection error in place.
Sys queued_bytes(int fd, const uint64_t* a, bool read) {
  int bytes = 0;
  if (ioctl(fd, read ? FIONREAD : TIOCOUTQ, &bytes) < 0) {
    // Linux refuses both queries on a TCP listener, whose byte queues are empty.
    int error = errno, listening = 0;
    socklen_t n = sizeof listening;
    if (error != EINVAL || getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &n) || !listening)
      return Sys::fail(d::err(error));
    bytes = 0;
  }
  return option_result(a, bytes);
}

// Darwin sys/socket.h: SO_LINGER uses hundredths of a second, SO_LINGER_SEC
// and Linux SO_LINGER use seconds. Round positive fractions up on Linux: zero
// would turn a graceful close into a reset. XNU stores a signed 16-bit tick count.
Sys socket_linger(int fd, const uint64_t* a, bool get, bool ticks) {
  linger value{};
  if (get) {
    socklen_t n = sizeof value;
    if (getsockopt(fd, SOL_SOCKET, SO_LINGER, &value, &n)) return Sys::fail(d::err(errno));
    if (ticks) value.l_linger *= 100;
    return option_result(a, value);
  }
  if (a[4] < sizeof value) return Sys::fail(d::EINVAL_);
  if (!copy_in(&value, a[3], sizeof value)) return Sys::fail(d::EFAULT_);
  if (value.l_linger < 0 || value.l_linger > (ticks ? INT16_MAX : INT16_MAX / 100))
    return Sys::fail(d::err(EDOM));
  if (ticks) value.l_linger = (value.l_linger + 99) / 100;
  return host(setsockopt(fd, SOL_SOCKET, SO_LINGER, &value, sizeof value));
}

// A new socket's low-water marks on XNU: one mbuf cluster to send (or the buffer, if smaller),
// one byte to receive.
constexpr int32_t kLowatDefault[2] = {2048, 1};

// The size the guest reads as the send (0) or receive (1) buffer: what it set, or the host's.
// -1 with errno on failure.
int guest_buffer(int fd, int which) {
  int value = 0;
  socklen_t n = sizeof value;
  if (getsockopt(fd, SOL_SOCKET, which ? SO_RCVBUF : SO_SNDBUF, &value, &n)) return -1;
  if (auto m = socket_meta(fd, false))
    if (int32_t asked = m->buf_size[which].load(std::memory_order_relaxed)) value = asked;
  return value;
}

// SO_SNDBUF and SO_RCVBUF. XNU keeps the size asked for, at most kern.ipc.maxsockbuf
// (d::kSbMax), and reads it back; it refuses a size below 1. Linux doubles what it is given
// (its bookkeeping) within net.core.[rw]mem_max and reads that back, so the sizes set are kept
// in the socket's SocketMeta, which its duplicates share and its close drops. A size never set
// here (or on a socket received from another process) reads as the host's. The setter takes
// the SocketMeta before the host call and records into it only if the descriptor still has it
// after: a close and a new socket on the number meanwhile never get the old socket's size.
Sys socket_buffer(int fd, const uint64_t* a, bool get, int opt) {
  const int which = opt == SO_RCVBUF;
  int value = 0;
  if (get) {
    value = guest_buffer(fd, which);
    if (value < 0) return Sys::fail(d::err(errno));
    return option_result(a, value);
  }
  if (a[4] < sizeof value) return Sys::fail(d::EINVAL_);
  if (!copy_in(&value, a[3], sizeof value)) return Sys::fail(d::EFAULT_);
  if (value < 1) return Sys::fail(d::EINVAL_);
  value = std::min(value, d::kSbMax);
  auto m = socket_meta(fd, true);
  if (setsockopt(fd, SOL_SOCKET, opt, &value, sizeof value)) return Sys::fail(d::err(errno));
  if (m && socket_meta(fd, false) == m) {
    m->buf_size[which].store(value, std::memory_order_relaxed);
    // A smaller buffer lowers the low-water mark to its size, and it stays so (socket_lowat);
    // the host waits for the receive mark too.
    int32_t mark = m->lowat[which].load(std::memory_order_relaxed);
    if ((mark ? mark : kLowatDefault[which]) > value) {
      if (which && setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &value, sizeof value))
        return Sys::fail(d::err(errno));
      m->lowat[which].store(value, std::memory_order_relaxed);
    }
  }
  return Sys::ok();
}

// SO_SNDLOWAT and SO_RCVLOWAT. XNU takes a mark of 1 or more, keeps it at most the buffer's
// size, and reads it back (tests/abi/sockopt.c). Linux refuses to set the send mark
// (ENOPROTOOPT), which Network.framework sets to a datagram's size when the datagram would
// block, before it waits for room to send it again. So both marks are kept in the socket's
// SocketMeta; the receive mark also goes to the host, whose readiness on a stream waits for
// that much. Whatever the send mark, a socket is writable when the host's (epoll's) says so.
Sys socket_lowat(int fd, const uint64_t* a, bool get, int which) {
  const int buf = guest_buffer(fd, which);
  if (buf < 0) return Sys::fail(d::err(errno));
  if (get) {
    int32_t mark = 0;
    if (auto m = socket_meta(fd, false)) mark = m->lowat[which].load(std::memory_order_relaxed);
    return option_result(a, std::min(mark ? mark : kLowatDefault[which], buf));
  }
  int value = 0;
  if (a[4] < sizeof value) return Sys::fail(d::EINVAL_);
  if (!copy_in(&value, a[3], sizeof value)) return Sys::fail(d::EFAULT_);
  if (value < 1) return Sys::fail(d::EINVAL_);
  value = std::min(value, buf);
  auto m = socket_meta(fd, true);
  if (which && setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &value, sizeof value))
    return Sys::fail(d::err(errno));
  if (m && socket_meta(fd, false) == m) m->lowat[which].store(value, std::memory_order_relaxed);
  return Sys::ok();
}

// Network.framework asks for both Darwin TCP_CONNECTION_INFO and TCP_INFO. They
// describe the same connection, but even their first four bytes differ. Layouts:
// XNU bsd/netinet/{tcp.h,tcp_private.h} (Darwin 27). Leave unavailable counters
// zero. The private ABI packs 64-bit counters on four-byte boundaries.
struct ConnectionInfo {
  uint8_t state, send_scale, receive_scale, pad;
  uint32_t options, flags, rto, mss, threshold, cwnd, send_window, queued, receive_window;
  uint32_t last_rtt, srtt, rtt_var, fast_open;
  uint64_t sent_packets, sent_bytes, resent_bytes, received_packets, received_bytes, reordered_bytes, resent_packets;
};
static_assert(sizeof(ConnectionInfo) == 112);

#pragma pack(push, 4)
struct TcpInfo {
  uint8_t state, options, send_scale, receive_scale;
  uint32_t flags, rto, send_mss, receive_mss, last_rtt, srtt, rtt_var, min_rtt;
  uint32_t threshold, cwnd, receive_window, send_window, send_next, receive_next, last_interface, queued;
  uint64_t sent_packets, sent_bytes, resent_bytes, unacked_bytes, received_packets, received_bytes;
  uint8_t reserved[168];
  uint64_t resent_packets;
  uint8_t tail[132];
};
#pragma pack(pop)
static_assert(offsetof(TcpInfo, sent_packets) == 68 && offsetof(TcpInfo, resent_packets) == 284);
static_assert(sizeof(TcpInfo) == 424);

// Linux include/net/tcp_states.h -> Darwin netinet/tcp_fsm.h.
uint8_t tcp_state(uint8_t state) {
  constexpr uint8_t states[] = {0, 4, 2, 3, 6, 9, 10, 0, 5, 8, 1, 7, 3};
  return state < std::size(states) ? states[state] : 0;
}

Sys tcp_info_option(int fd, const uint64_t* a, bool public_info) {
  // Linux appends fields to tcp_info. On older kernels the unreturned tail
  // stays zero. The receive window is newer than some build hosts' headers.
  tcp_info t{};
  socklen_t len = sizeof t;
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &t, &len)) return Sys::fail(d::err(errno));
  auto ms = [](uint32_t us) { return us / 1000 + (us % 1000 != 0); };
  auto bytes = [&](uint32_t segments) {
    return static_cast<uint32_t>(std::min<uint64_t>(uint64_t{segments} * t.tcpi_snd_mss, UINT32_MAX));
  };
  TcpInfo info{};
  info.state = tcp_state(t.tcpi_state);
  info.options = t.tcpi_options & 0xf;  // timestamps, SACK, window scaling, ECN
  info.send_scale = t.tcpi_snd_wscale;
  info.receive_scale = t.tcpi_rcv_wscale;
  info.flags = t.tcpi_ca_state == TCP_CA_Recovery || t.tcpi_ca_state == TCP_CA_Loss;
  info.rto = ms(t.tcpi_rto);
  info.send_mss = t.tcpi_snd_mss;
  info.receive_mss = t.tcpi_rcv_mss;
  info.srtt = ms(t.tcpi_rtt);
  info.rtt_var = ms(t.tcpi_rttvar);
  info.min_rtt = ms(t.tcpi_min_rtt);
  info.threshold = bytes(t.tcpi_snd_ssthresh);
  info.cwnd = bytes(t.tcpi_snd_cwnd);
  auto windows = [&]<typename T>(const T& tcp) {
    if constexpr (requires { tcp.tcpi_snd_wnd; }) info.send_window = tcp.tcpi_snd_wnd;
    if constexpr (requires { tcp.tcpi_rcv_wnd; }) info.receive_window = tcp.tcpi_rcv_wnd;
  };
  windows(t);
  int queued = 0;
  if (info.state >= 4 && !ioctl(fd, TIOCOUTQ, &queued) && queued > 0) info.queued = queued;
  if (info.queued > t.tcpi_notsent_bytes) info.unacked_bytes = info.queued - t.tcpi_notsent_bytes;
  info.sent_packets = t.tcpi_data_segs_out;
  info.sent_bytes = t.tcpi_bytes_sent;
  info.resent_bytes = t.tcpi_bytes_retrans;
  info.resent_packets = t.tcpi_total_retrans;
  info.received_packets = t.tcpi_data_segs_in;
  info.received_bytes = t.tcpi_bytes_received;
  if (public_info) {
    ConnectionInfo result{info.state, info.send_scale, info.receive_scale, 0,
                          info.options, info.flags, info.rto, info.send_mss, info.threshold, info.cwnd,
                          info.send_window, info.queued, info.receive_window, info.last_rtt, info.srtt,
                          info.rtt_var, 0, info.sent_packets, info.sent_bytes, info.resent_bytes,
                          info.received_packets, info.received_bytes, 0, info.resent_packets};
    return option_result(a, result);
  }
  sockaddr_storage peer{};
  len = sizeof peer;
  if (!getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &len))
    info.last_interface = loopback(peer) ? 1 : kInterfaceIndex;
  return option_result(a, info);
}

// XNU bsd/netinet/in.h MCAST_JOIN_GROUP (80) / MCAST_LEAVE_GROUP (81) use #pragma pack(4)
// struct group_req (4B gr_interface + 128B sockaddr_storage = 132B on arm64); also accept
// 8-byte-aligned 136B layout.
Sys mcast_group_option(int fd, bool get, bool join, uint64_t addr, uint64_t len) {
  if (get) return Sys::fail(d::ENOPROTOOPT_);
  if (!addr || len < 32) return Sys::fail(d::EINVAL_);
  const size_t copy_n = std::min<uint64_t>(len, 136);
  uint8_t raw[136] = {};
  if (!copy_in(raw, addr, copy_n)) return Sys::fail(d::EFAULT_);
  uint32_t gif = 0;
  memcpy(&gif, raw, 4);
  const size_t sa_off = (copy_n >= 136 && raw[4] == 0 && raw[5] == 0 &&
                         (raw[9] == 2 || raw[9] == 30)) ? 8 : 4;
  const uint8_t* sa = raw + sa_off;
  const uint8_t fam = sa[1];
  const uint32_t hif = guest_ifindex_to_host(gif);
  if (fam == 2) {  // Darwin AF_INET (sin_addr at +4)
    ip_mreqn mr{};
    memcpy(&mr.imr_multiaddr, sa + 4, 4);
    mr.imr_ifindex = static_cast<int>(hif);
    if (mr.imr_multiaddr.s_addr == htonl(0xe00000fb) && (!gif || gif == kInterfaceIndex)) {
      if (auto link = wifi::carplay_link()) mr.imr_address.s_addr = link.local;
    }
    return host(setsockopt(fd, IPPROTO_IP, join ? 35 /*IP_ADD_MEMBERSHIP*/ : 36 /*IP_DROP_MEMBERSHIP*/,
                           &mr, sizeof mr));
  }
  if (fam == 30) {  // Darwin AF_INET6 (sin6_addr at +8)
    ipv6_mreq mr6{};
    memcpy(&mr6.ipv6mr_multiaddr, sa + 8, 16);
    if (is_ipv6_link_scoped(mr6.ipv6mr_multiaddr.s6_addr)) {
      mr6.ipv6mr_multiaddr.s6_addr[2] = 0;
      mr6.ipv6mr_multiaddr.s6_addr[3] = 0;
    }
    mr6.ipv6mr_interface = static_cast<int>(hif);
    return host(setsockopt(fd, IPPROTO_IPV6, join ? 20 /*IPV6_ADD_MEMBERSHIP*/ : 21 /*IPV6_DROP_MEMBERSHIP*/,
                           &mr6, sizeof mr6));
  }
  return Sys::fail(d::EAFNOSUPPORT_);
}

int parse_bool_opt(uint64_t addr, uint64_t len, bool* out_on, bool allow_byte = true) {
  if (!addr || (allow_byte ? (len != 1 && len < sizeof(int)) : (len < sizeof(int))))
    return d::EINVAL_;
  if (allow_byte && len == 1) {
    uint8_t v = 0;
    if (!copy_in(&v, addr, 1)) return d::EFAULT_;
    *out_on = v != 0;
    return 0;
  }
  int v = 0;
  if (!copy_in(&v, addr, sizeof v)) return d::EFAULT_;
  *out_on = v != 0;
  return 0;
}

// Individual Darwin receive-cmsg getters report only their own requested bit while enabling
// the shared Linux option when any bit in `group_mask` is set; updates commit after host success.
Sys recv_cmsg_option(int fd, const uint64_t* a, bool get, int linux_level, int linux_opt,
                     uint8_t bit, uint8_t group_mask) {
  if (get) {
    int enabled = (get_recv_cmsg_mask(fd) & bit) ? 1 : 0;
    return option_result(a, enabled);
  }
  bool on = false;
  if (int e = parse_bool_opt(a[3], a[4], &on)) return Sys::fail(e);
  const uint8_t cur = get_recv_cmsg_mask(fd);
  const uint8_t next = on ? static_cast<uint8_t>(cur | bit) : static_cast<uint8_t>(cur & ~bit);
  int lval = (next & group_mask) ? 1 : 0;
  if (setsockopt(fd, linux_level, linux_opt, &lval, sizeof lval) < 0)
    return Sys::fail(d::err(errno));
  set_recv_cmsg_bit(fd, bit, on);
  return Sys::ok();
}

// Darwin SO_REUSEPORT (0x0200) allows UDP multicast/broadcast sharing across UIDs, whereas
// Linux requires SO_REUSEADDR too. Track SO_REUSEADDR and SO_REUSEPORT independently on
// SOCK_DGRAM so disabling SO_REUSEPORT never clears an explicitly enabled SO_REUSEADDR.
Sys reuse_socket_option(int fd, const uint64_t* a, bool get, bool is_reuseport) {
  int stype = 0;
  socklen_t slen = sizeof stype;
  const bool is_dgram = (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) == 0 && stype == SOCK_DGRAM);
  if (!is_dgram) {
    const int lopt = is_reuseport ? SO_REUSEPORT : SO_REUSEADDR;
    if (!get) return host_setsockopt_guest(fd, SOL_SOCKET, lopt, a[3], a[4]);
    return host_getsockopt_guest(fd, SOL_SOCKET, lopt, a[3], a[4]);
  }
  if (get) {
    if (is_reuseport) {
      int val = 0;
      socklen_t vlen = sizeof val;
      if (getsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &val, &vlen) < 0) return Sys::fail(d::err(errno));
      return option_result(a, val ? 1 : 0);
    }
    int enabled = (get_reuse_mask(fd) & kGuestReuseAddr) ? 1 : 0;
    return option_result(a, enabled);
  }
  bool on = false;
  if (int e = parse_bool_opt(a[3], a[4], &on, false)) return Sys::fail(e);
  const uint8_t cur = get_reuse_mask(fd);
  const bool want_addr = is_reuseport ? ((cur & kGuestReuseAddr) != 0) : on;
  const bool want_port = is_reuseport ? on : ((cur & kGuestReusePort) != 0);
  const uint8_t next = static_cast<uint8_t>(
      kGuestReuseTracked | (want_addr ? kGuestReuseAddr : 0) | (want_port ? kGuestReusePort : 0));
  int host_addr = (want_addr || want_port) ? 1 : 0;
  if (is_reuseport) {
    int host_port = want_port ? 1 : 0;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &host_port, sizeof host_port) < 0)
      return Sys::fail(d::err(errno));
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &host_addr, sizeof host_addr);
    set_reuse_mask(fd, next);
  } else {
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &host_addr, sizeof host_addr) < 0)
      return Sys::fail(d::err(errno));
    set_reuse_mask(fd, next);
  }
  return Sys::ok();
}

// SO_NOSIGPIPE (XNU bsd/sys/socket.h 0x1022) shares the open file description's
// O_NOATIME bit with fcntl(F_SETNOSIGPIPE / F_GETNOSIGPIPE), matching XNU where
// both toggle SOF_NOSIGPIPE on the socket.
Sys socket_nosigpipe(int fd, const uint64_t* a, bool get) {
  if (get) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return Sys::fail(d::err(errno));
    return option_result(a, (flags & O_NOATIME) ? 1 : 0);
  }
  if (a[4] < sizeof(int)) return Sys::fail(d::EINVAL_);
  int val = 0;
  if (!copy_in(&val, a[3], sizeof val)) return Sys::fail(d::EFAULT_);
  return set_fd_nosigpipe(fd, val != 0);
}

// XNU uipc_ctloutput (bsd/kern/uipc_usrreq.c): peer identity options are read-only
// (setsockopt returns EFAULT for NULL optval with nonzero len, otherwise EOPNOTSUPP),
// LOCAL_PEERCRED is stream-only (EINVAL on SOCK_DGRAM) and returns connection-time
// xucred (immutable across peer privilege drops, closes, and exits), listening/unconnected/
// disconnected/exited guest sockets fail with ENOTCONN (while live external host peers keep
// ESRCH for guest/panel/mac-input.c), and values copy out via sooptcopyout truncation.
Sys local_peer_option(int fd, int opt, const uint64_t* a, bool get) {
  if (!get) {
    if (!a[3] && static_cast<uint32_t>(a[4]) != 0) return Sys::fail(d::EFAULT_);
    return Sys::fail(d::EOPNOTSUPP_);
  }
  socklen_t cap = 0;
  if (a[3] && !copy_in(&cap, a[4], sizeof cap)) return Sys::fail(d::EFAULT_);
  int stype = 0;
  socklen_t slen = sizeof stype;
  if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) < 0) return Sys::fail(d::err(errno));
  if (opt == kLocalPeerCred && stype != SOCK_STREAM) return Sys::fail(d::EINVAL_);
  // Linux unix_listen() populates sk_peer_pid with the listener's own PID so accepted
  // sockets inherit it; reject listening sockets as XNU does (ENOTCONN).
  int listening = 0;
  socklen_t llen = sizeof listening;
  if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &llen) == 0 && listening)
    return Sys::fail(d::ENOTCONN_);

  int32_t peer_host_pid = 0;
  UnixPeerTable::Conn conn{};
  bool have_conn = false;
  if (stype == SOCK_DGRAM) {
    sockaddr_un peer_un{};
    socklen_t peer_un_len = sizeof peer_un;
    if (getpeername(fd, reinterpret_cast<sockaddr*>(&peer_un), &peer_un_len) < 0)
      return Sys::fail(d::ENOTCONN_);
    have_conn = unix_peer_lookup_conn(fd, &conn);
    if (have_conn && conn.has_dgram_peer) {
      if (unix_bound_is_closed(conn.peer_dev, conn.peer_ino, conn.peer_bound_seq))
        return Sys::fail(d::ENOTCONN_);
      peer_host_pid = conn.peer_host_pid;
    } else {
      if (have_conn && conn.peer_closed) return Sys::fail(d::ENOTCONN_);
      ucred peer{};
      socklen_t peer_len = sizeof peer;
      if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) < 0)
        return Sys::fail(d::err(errno));
      if (peer.pid <= 0) return Sys::fail(d::ENOTCONN_);
      peer_host_pid = peer.pid;
    }
  } else {
    // Check SO_PEERCRED first: on Linux sk_peer_pid is 0 iff the socket was never connected
    // (and stays populated after peer close/exit/reap), preventing a fresh unconnected socket
    // whose sockfs inode was recycled from matching any stale table slot.
    ucred peer{};
    socklen_t peer_len = sizeof peer;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &peer_len) < 0)
      return Sys::fail(d::err(errno));
    if (peer.pid <= 0) return Sys::fail(d::ENOTCONN_);
    peer_host_pid = peer.pid;
    have_conn = unix_peer_lookup_conn(fd, &conn);
    if (opt == kLocalPeerCred && have_conn && conn.has_xucred) {
      return option_result(a, conn.xucred, cap);
    }
    // Detect peer socket close on SOCK_STREAM (XNU unp_disconnect sets unp_conn = NULL ->
    // ENOTCONN for PID/EPID/TOKEN even while the peer process stays alive, whereas
    // shutdown(SHUT_WR/SHUT_RDWR) on either end keeps unp_conn valid until close()).
    if (opt != kLocalPeerCred) {
      if (have_conn && conn.peer_closed) return Sys::fail(d::ENOTCONN_);
      const bool peer_shut = have_conn && conn.peer_shut_rdwr != 0;
      auto m = socket_meta(fd, false);
      const bool local_wr_shut = m && m->self_shutdown_wr.load(std::memory_order_acquire);
      if (!peer_shut && !local_wr_shut) {
        pollfd pfd{fd, 0, 0};
        if (poll(&pfd, 1, 0) >= 0 && (pfd.revents & POLLHUP)) return Sys::fail(d::ENOTCONN_);
      }
    }
  }

  const bool peer_is_guest = have_conn && conn.peer_is_guest != 0;
  proc::PeerIdentity id{};
  const proc::PeerLookup lookup = proc::peer_identity_of_host_pid(peer_host_pid, &id);
  if (lookup == proc::PeerLookup::kExitedGuest) return Sys::fail(d::ENOTCONN_);
  if (lookup == proc::PeerLookup::kNotGuest || id.pid <= 0) {
    // Preserve ESRCH for a live external host peer outside the guest process table
    // (Android panel connecting to guest/panel/mac-input.c). Reaped guest peers return ENOTCONN.
    if (!peer_is_guest && (::kill(peer_host_pid, 0) == 0 || errno == EPERM))
      return Sys::fail(d::ESRCH_);
    return Sys::fail(d::ENOTCONN_);
  }
  if (opt == kLocalPeerPid || opt == kLocalPeerEpid) return option_result(a, id.pid, cap);
  if (opt == kLocalPeerCred) {
    DarwinXucred xu = make_darwin_xucred(id.cred);
    return option_result(a, xu, cap);
  }
  // LOCAL_PEERTOKEN (6): 32-byte audit_token_t matching TASK_AUDIT_TOKEN (mig.cpp) and
  // Mach message audit trailers (ipc.cpp):
  //   {auid, euid, egid, ruid, rgid, pid, asid, pidversion}
  auto audit = trap::audit_identity_of_pid(id.pid);
  int32_t tok[8] = {audit.auid, static_cast<int32_t>(id.cred.euid),
                    static_cast<int32_t>(id.cred.egid), static_cast<int32_t>(id.cred.ruid),
                    static_cast<int32_t>(id.cred.rgid), id.pid, audit.asid, 1};
  return option_result(a, tok, cap);
}

Sys socket_option(int fd, const uint64_t* a, bool get) {
  int level = a[1], opt = a[2];
  int domain;
  socklen_t domain_len = sizeof domain;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &domain_len) < 0) {
    if (errno == EBADF) return Sys::fail(d::EBADF_);
    // Non-socket descriptors (e.g. eventfd for PF_SYSTEM): advisory options.
    if (get && a[3] && a[4]) {
      uint32_t n = 0;
      if (!copy_in(&n, a[4], sizeof n)) return Sys::fail(d::EFAULT_);
      n = std::min(n, 4096u);
      if (n && !zero_guest(a[3], n)) return Sys::fail(d::EFAULT_);
    }
    return Sys::ok();
  }
  // Local (AF_UNIX) peer identity options: Darwin SOL_LOCAL (0) LOCAL_PEERCRED (1),
  // LOCAL_PEERPID (2), LOCAL_PEEREPID (3), LOCAL_PEERTOKEN (6). Exclude emulated
  // AF_ROUTE, PF_SYSTEM (control/event), and lo_convert loopback sockets, which share
  // AF_UNIX on the host.
  if (domain == AF_UNIX && level == 0 &&
      (opt == kLocalPeerCred || opt == kLocalPeerPid || opt == kLocalPeerEpid ||
       opt == kLocalPeerToken) &&
      !net_route_fd(fd) && !is_pf_system_fd(fd) && lo_bound_port(fd) < 0) {
    return local_peer_option(fd, opt, a, get);
  }
  // A private loopback socket (lo_convert) has its socket-level options, time limits included.
  // SO_TYPE describes the socket itself, even for local socket pairs.  Programs
  // such as libuv use it to decide how those descriptors carry stdio.
  const bool type_query = get && level == 0xffff && opt == 0x1008 && domain == AF_UNIX;
  const bool route_type = type_query && net_route_fd(fd);
  // A local socket's buffer sizes are real: Firefox's IPC channel (ipc_channel_posix.cc
  // SetPipe) asks SO_SNDBUF of its socket pair and aborts on an answer of 0.
  if (get && domain == AF_UNIX && level == 0xffff && (opt == 0x1001 || opt == 0x1002)) {
    int value = 0;
    socklen_t size = sizeof value;
    if (getsockopt(fd, SOL_SOCKET, opt == 0x1001 ? SO_SNDBUF : SO_RCVBUF, &value, &size) < 0)
      return Sys::fail(d::err(errno));
    return option_result(a, value);
  }
  // Local sockets also have real send/receive deadlines, readable data, and SO_NOSIGPIPE.
  // Use the same Darwin conversions as Internet sockets.
  const bool local_io = domain == AF_UNIX && level == 0xffff &&
                        (opt == 0x1005 || opt == 0x1006 || opt == 0x1022 || (get && opt == 0x1020));
  if (domain != AF_INET && domain != AF_INET6 && !local_io &&
      !(domain == AF_UNIX && level == 0xffff && lo_bound_port(fd) >= 0) && !type_query) {
    // Local socket pairs and inert control sockets have advisory options.
    if (get && a[3] && a[4]) {
      uint32_t n = 0;
      if (!copy_in(&n, a[4], sizeof n)) return Sys::fail(d::EFAULT_);
      n = std::min(n, 4096u);
      if (n && !zero_guest(a[3], n)) return Sys::fail(d::EFAULT_);
    }
    return Sys::ok();
  }
  const bool out_if = get && level == IPPROTO_IP && opt == kIpOutIf;
  const int darwin_level = level, darwin_opt = opt;
  bool policy = false;       // advisory int Darwin options: set is accepted, get answers 0
  bool uuid_policy = false;  // NECP / delegation uuid_t (16-byte) options
  bool bytes_policy = false; // variable-length NECP attributes option
  bool is_timeval = false;
  bool known = true;
  if (out_if) {
  } else if (level == 0xffff) {
    // Darwin SOL_SOCKET option numbers (XNU bsd/sys/socket.h & bsd/sys/socket_private.h).
    constexpr int kSoAcceptConn = 0x0002;
    constexpr int kSoReuseAddr = 0x0004;
    constexpr int kSoKeepAlive = 0x0008;
    constexpr int kSoDontRoute = 0x0010;
    constexpr int kSoBroadcast = 0x0020;
    constexpr int kSoLinger = 0x0080;
    constexpr int kSoOobInline = 0x0100;
    constexpr int kSoReusePort = 0x0200;
    constexpr int kSoTimestamp = 0x0400;
    constexpr int kSoTimestampMonotonic = 0x0800;
    constexpr int kSoSndBuf = 0x1001;
    constexpr int kSoRcvBuf = 0x1002;
    constexpr int kSoSndLowat = 0x1003;
    constexpr int kSoRcvLowat = 0x1004;
    constexpr int kSoSndTimeo = 0x1005;
    constexpr int kSoRcvTimeo = 0x1006;
    constexpr int kSoError = 0x1007;
    constexpr int kSoType = 0x1008;
    constexpr int kSoNread = 0x1020;
    constexpr int kSoNoSigPipe = 0x1022;
    constexpr int kSoNoAddrErr = 0x1023;
    constexpr int kSoNwrite = 0x1024;
    constexpr int kSoLingerSec = 0x1080;
    constexpr int kSoRestrictions = 0x1081;
    constexpr int kSoRandomPort = 0x1082;
    constexpr int kSoNpExtensions = 0x1083;
    constexpr int kSoTrafficClass = 0x1086;
    constexpr int kSoRecvTrafficClass = 0x1087;
    constexpr int kSoOpportunistic = 0x1102;
    constexpr int kSoRecvAnyIf = 0x1104;
    constexpr int kSoTrafficMgtBackground = 0x1105;
    constexpr int kSoDelegated = 0x1107;
    constexpr int kSoDelegatedUuid = 0x1108;
    constexpr int kSoNecpAttributes = 0x1109;
    constexpr int kSoNecpClientUuid = 0x1111;
    constexpr int kSoExtBkIdle = 0x1114;
    constexpr int kSoNetServiceType = 0x1116;
    constexpr int kSoNetSvcMarkingLevel = 0x1119;
    constexpr int kSoMarkKnownTracker = 0x111c;
    constexpr int kSoTimestampContinuous = 0x111f;
    constexpr int kSoNecpListenUuid = 0x1120;
    constexpr int kSoWanOnly = 0x8000;
    constexpr int kSoNoWakeFromSleep = 0x10000;
    constexpr int kSoNoApnFallbk = 0x20000;
    constexpr int kSoTimestampContinuousIos26 = 0x40000;
    level = SOL_SOCKET;
    switch (opt) {
      case kSoAcceptConn: opt = SO_ACCEPTCONN; break;
      case kSoReuseAddr: return reuse_socket_option(fd, a, get, false);
      case kSoKeepAlive: opt = SO_KEEPALIVE; break;
      case kSoDontRoute: opt = SO_DONTROUTE; break;
      case kSoBroadcast: opt = SO_BROADCAST; break;
      case kSoLinger: case kSoLingerSec: return socket_linger(fd, a, get, opt == kSoLinger);
      case kSoOobInline: opt = SO_OOBINLINE; break;
      case kSoReusePort: return reuse_socket_option(fd, a, get, true);
      case kSoSndBuf: return socket_buffer(fd, a, get, SO_SNDBUF);
      case kSoRcvBuf: return socket_buffer(fd, a, get, SO_RCVBUF);
      case kSoSndLowat: return socket_lowat(fd, a, get, 0);
      case kSoRcvLowat: return socket_lowat(fd, a, get, 1);
      case kSoSndTimeo: opt = SO_SNDTIMEO; is_timeval = true; break;
      case kSoRcvTimeo: opt = SO_RCVTIMEO; is_timeval = true; break;
      case kSoError:
        if (get) return socket_error(fd, a);
        opt = SO_ERROR;
        break;
      case kSoType: opt = SO_TYPE; break;
      case kSoNread:
      case kSoNwrite:
        if (!get) return Sys::fail(d::ENOPROTOOPT_);
        return queued_bytes(fd, a, opt == kSoNread);
      case kSoNoSigPipe: return socket_nosigpipe(fd, a, get);
      case kSoTimestamp:
      case kSoTimestampMonotonic:
      case kSoTimestampContinuous:
      case kSoTimestampContinuousIos26:
      case kSoNoAddrErr:
      case kSoRestrictions:
      case kSoRandomPort:
      case kSoTrafficClass:
      case kSoRecvTrafficClass:
      case kSoOpportunistic:
      case kSoRecvAnyIf:
      case kSoTrafficMgtBackground:
      case kSoDelegated:
      case kSoExtBkIdle:
      case kSoNetServiceType:
      case kSoNetSvcMarkingLevel:
      case kSoMarkKnownTracker:
      case kSoWanOnly:
      case kSoNoWakeFromSleep:
      case kSoNoApnFallbk:
        if (!get) return Sys::ok();
        policy = true;
        break;
      case kSoDelegatedUuid:
      case kSoNecpClientUuid:
      case kSoNecpListenUuid:
        uuid_policy = true;
        break;
      case kSoNpExtensions:
      case kSoNecpAttributes:
        bytes_policy = true;
        break;
      default: known = false; break;
    }
  } else if (level == IPPROTO_IP) {
    switch (opt) {
      case 2: {  // Darwin IP_HDRINCL
        if (!get) {
          int val = 0;
          if (a[4] >= 4 && copy_in(&val, a[3], 4)) icmp_set_hdrincl(fd, val != 0);
          return Sys::ok();
        }
        int val = icmp_get_hdrincl(fd) ? 1 : 0;
        return option_result(a, val);
      }
      case 3: opt = IP_TOS; break;
      case 4: opt = IP_TTL; break;
      case 24: opt = IP_RECVTTL; break;
      case 27: opt = IP_RECVTOS; break;
      case 9:    // Darwin IP_MULTICAST_IF -> Linux IP_MULTICAST_IF (32)
      case 66: { // Darwin IP_MULTICAST_IFINDEX -> Linux IP_MULTICAST_IF (32)
        if (get && opt == 9) { opt = 32 /*IP_MULTICAST_IF*/; break; }
        if (get) { policy = true; break; }
        if (!a[3] || a[4] < 4) return Sys::fail(d::EINVAL_);
        ip_mreqn mr{};
        if (opt == 66) {
          uint32_t gif = 0;
          if (!copy_in(&gif, a[3], 4)) return Sys::fail(d::EFAULT_);
          mr.imr_ifindex = static_cast<int>(guest_ifindex_to_host(gif));
        } else if (a[4] >= 12) {
          if (!copy_in(&mr, a[3], 12)) return Sys::fail(d::EFAULT_);
          mr.imr_ifindex = static_cast<int>(guest_ifindex_to_host(static_cast<uint32_t>(mr.imr_ifindex)));
        } else {
          if (!copy_in(&mr.imr_address, a[3], 4)) return Sys::fail(d::EFAULT_);
        }
        return host(setsockopt(fd, IPPROTO_IP, 32 /*IP_MULTICAST_IF*/, &mr, sizeof mr));
      }
      case 10:
      case 11: {  // Darwin IP_MULTICAST_TTL (10) / IP_MULTICAST_LOOP (11)
        if (!get) {
          if (!a[3] || (a[4] != 1 && a[4] < 4)) return Sys::fail(d::EINVAL_);
          int val = 0;
          if (a[4] == 1) {
            uint8_t b = 0;
            if (!copy_in(&b, a[3], 1)) return Sys::fail(d::EFAULT_);
            val = static_cast<int>(b);
          } else {
            if (!copy_in(&val, a[3], sizeof val)) return Sys::fail(d::EFAULT_);
          }
          return host(setsockopt(fd, IPPROTO_IP, (opt == 10) ? 33 : 34, &val, sizeof val));
        }
        opt = (opt == 10) ? 33 : 34;
        break;
      }
      case 12:
      case 13: {  // Darwin IP_ADD_MEMBERSHIP (12) / IP_DROP_MEMBERSHIP (13)
        if (get) return Sys::fail(d::ENOPROTOOPT_);
        if (!a[3] || a[4] < 8) return Sys::fail(d::EINVAL_);
        uint8_t raw[8];
        if (!copy_in(raw, a[3], sizeof raw)) return Sys::fail(d::EFAULT_);
        ip_mreqn mr{};
        memcpy(&mr.imr_multiaddr, raw, 4);
        memcpy(&mr.imr_address, raw + 4, 4);
        if (mr.imr_multiaddr.s_addr == htonl(0xe00000fb) && !mr.imr_address.s_addr) {
          if (auto link = wifi::carplay_link()) mr.imr_address.s_addr = link.local;
        }
        return host(setsockopt(fd, IPPROTO_IP, (opt == 12) ? 35 : 36, &mr, sizeof mr));
      }
      case 7:   // Darwin IP_RECVDSTADDR (XNU bsd/netinet/in.h) -> Linux IP_PKTINFO (8)
      case 20:  // Darwin IP_RECVIF (XNU bsd/netinet/in.h) -> Linux IP_PKTINFO (8)
      case kDarwinIpPktInfo: {
        uint8_t bit = (opt == 7) ? kRecvIpDstAddr : (opt == 20 ? kRecvIpIf : kRecvIpPktInfo);
        return recv_cmsg_option(fd, a, get, IPPROTO_IP, kLinuxIpPktInfo, bit,
                                kRecvIpPktInfo | kRecvIpDstAddr | kRecvIpIf);
      }
      case 23:  // Darwin IP_STRIPHDR
      case 25:  // Darwin IP_BOUND_IF (one interface)
      case 69:  // Darwin IP_NO_IFT_CELLULAR
        if (!get) return Sys::ok();
        policy = true;
        break;
      case 28: {  // Darwin IP_DONTFRAG: a datagram over the path MTU is EMSGSIZE, never fragments
        int val = 0;
        if (get) {
          socklen_t n = sizeof val;
          if (getsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &val, &n) < 0) return Sys::fail(d::err(errno));
          return option_result(a, int{val == IP_PMTUDISC_DO});
        }
        if (a[4] < 4) return Sys::fail(d::EINVAL_);
        if (!copy_in(&val, a[3], sizeof val)) return Sys::fail(d::EFAULT_);
        val = val ? IP_PMTUDISC_DO : IP_PMTUDISC_WANT;
        return host(setsockopt(fd, IPPROTO_IP, IP_MTU_DISCOVER, &val, sizeof val));
      }
      case 80:  // Darwin MCAST_JOIN_GROUP
      case 81:  // Darwin MCAST_LEAVE_GROUP
        return mcast_group_option(fd, get, opt == 80, a[3], a[4]);
      default: known = false; break;
    }
  } else if (level == IPPROTO_TCP) {
    switch (opt) {
      case 1: opt = TCP_NODELAY; break;
      case 2: opt = TCP_MAXSEG; break;
      case 0x10: opt = TCP_KEEPIDLE; break;  // TCP_KEEPALIVE: idle seconds before probes
      case 0x101: opt = TCP_KEEPINTVL; break;
      case 0x102: opt = TCP_KEEPCNT; break;
      case 0x106: case 0x200: case 0x201: {
        int type;
        socklen_t size = sizeof type;
        if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &size)) return Sys::fail(d::err(errno));
        if (type != SOCK_STREAM) return Sys::fail(d::EINVAL_);
        if (opt != 0x201) {
          if (!get) return Sys::fail(d::ENOPROTOOPT_);
          return tcp_info_option(fd, a, opt == 0x106);
        }
        // TCP_NOTSENT_LOWAT is in bytes on both hosts. Darwin rejects a negative threshold.
        int value;
        if (!get) {
          if (a[4] < sizeof value) return Sys::fail(d::EINVAL_);
          if (!copy_in(&value, a[3], sizeof value)) return Sys::fail(d::EFAULT_);
          if (value < 0) return Sys::fail(d::EINVAL_);
          return host(setsockopt(fd, level, TCP_NOTSENT_LOWAT, &value, sizeof value));
        }
        size = sizeof value;
        if (getsockopt(fd, level, TCP_NOTSENT_LOWAT, &value, &size)) return Sys::fail(d::err(errno));
        return option_result(a, value);
      }
      // TCP_NOPUSH, TCP_NOOPT, TCP_CONNECTIONTIMEOUT, TCP_RXT_CONNDROPTIME, TCP_KEEPALIVE_OFFLOAD,
      // TCP_RXT_FINDROP, TCP_SENDMOREACKS, TCP_ENABLE_ECN, TCP_FASTOPEN, TCP_NOTSENT_LOWAT extras
      case 4: case 8: case 0x20: case 0x80: case 0x81: case 0x100:
      case 0x103: case 0x104: case 0x105: case 0x108: case 0x202: case 0x203:
        if (!get) return Sys::ok();
        policy = true;
        break;
      // The MPTCP options (MPTCP_SERVICE_TYPE 0x213 and up, which Network.framework sets on
      // assistantd's Siri connection): an AF_MULTIPATH socket's, whose one subflow has no use
      // for them.
      case 0x213: case 0x214: case 0x215: case 0x216: case 0x217: case 0x218: case 0x219: case 0x21a:
        if (!is_multipath_fd(fd)) { known = false; break; }
        if (!get) return Sys::ok();
        policy = true;
        break;
      default: known = false; break;
    }
  } else if (level == IPPROTO_IPV6) {
    switch (opt) {
      case 4: opt = IPV6_UNICAST_HOPS; break;
      case 9:    // Darwin IPV6_MULTICAST_IF -> Linux IPV6_MULTICAST_IF (17)
      case 76: { // Darwin IPV6_UNICAST_IF -> Linux IPV6_UNICAST_IF (76)
        if (get) { policy = true; break; }
        if (!a[3] || a[4] < 4) return Sys::fail(d::EINVAL_);
        uint32_t gif = 0;
        if (!copy_in(&gif, a[3], 4)) return Sys::fail(d::EFAULT_);
        if (opt == 76) gif = ntohl(gif);
        uint32_t hif = guest_ifindex_to_host(gif);
        if (opt == 76) {
          uint32_t be = htonl(hif);
          return host(setsockopt(fd, IPPROTO_IPV6, 76, &be, sizeof be));
        }
        int if_host = static_cast<int>(hif);
        return host(setsockopt(fd, IPPROTO_IPV6, 17, &if_host, sizeof if_host));
      }
      case 10:
      case 11: {  // Darwin IPV6_MULTICAST_HOPS (10) / IPV6_MULTICAST_LOOP (11)
        if (!get) {
          if (!a[3] || (a[4] != 1 && a[4] < 4)) return Sys::fail(d::EINVAL_);
          int val = 0;
          if (a[4] == 1) {
            uint8_t b = 0;
            if (!copy_in(&b, a[3], 1)) return Sys::fail(d::EFAULT_);
            val = static_cast<int>(b);
          } else {
            if (!copy_in(&val, a[3], sizeof val)) return Sys::fail(d::EFAULT_);
          }
          return host(setsockopt(fd, IPPROTO_IPV6, (opt == 10) ? 18 : 19, &val, sizeof val));
        }
        opt = (opt == 10) ? 18 : 19;
        break;
      }
      case 12:
      case 13: {  // Darwin IPV6_JOIN_GROUP (12) / IPV6_LEAVE_GROUP (13)
        if (get) return Sys::fail(d::ENOPROTOOPT_);
        if (!a[3] || a[4] < 20) return Sys::fail(d::EINVAL_);
        uint8_t raw[20];
        if (!copy_in(raw, a[3], sizeof raw)) return Sys::fail(d::EFAULT_);
        ipv6_mreq mr6{};
        memcpy(&mr6.ipv6mr_multiaddr, raw, 16);
        if (is_ipv6_link_scoped(mr6.ipv6mr_multiaddr.s6_addr)) {
          mr6.ipv6mr_multiaddr.s6_addr[2] = 0;
          mr6.ipv6mr_multiaddr.s6_addr[3] = 0;
        }
        uint32_t gif = 0;
        memcpy(&gif, raw + 16, 4);
        mr6.ipv6mr_interface = static_cast<int>(guest_ifindex_to_host(gif));
        return host(setsockopt(fd, IPPROTO_IPV6, (opt == 12) ? 20 : 21, &mr6, sizeof mr6));
      }
      case kDarwinIpv62292HopLimit:  // Darwin IPV6_2292HOPLIMIT (20, XNU bsd/netinet6/in6.h)
      case kDarwinIpv6RecvHopLimit:  // Darwin IPV6_RECVHOPLIMIT (37, XNU bsd/netinet6/in6.h)
        return recv_cmsg_option(fd, a, get, IPPROTO_IPV6, kLinuxIpv6RecvHopLimit,
                                opt == kDarwinIpv62292HopLimit ? kRecvIpv62292Hop : kRecvIpv6HopLimit,
                                kRecvIpv6HopLimit | kRecvIpv62292Hop);
      case 27: opt = IPV6_V6ONLY; break;
      case 35: opt = kLinuxIpv6RecvTclass; break;  // Darwin IPV6_RECVTCLASS (35, XNU bsd/netinet6/in6.h)
      case kDarwinIpv6Tclass: opt = IPV6_TCLASS; break;
      case kDarwinIpv6HopLimit: opt = kLinuxIpv6HopLimit; break;
      case 42:  // Darwin IPV6_USE_MIN_MTU (XNU bsd/netinet6/in6.h)
      case 63:  // Darwin IPV6_PREFER_TEMPADDR
      case 125: // Darwin IPV6_BOUND_IF
        if (!get) return Sys::ok();
        policy = true;
        break;
      case 62: opt = 62; break;  // Darwin IPV6_DONTFRAG, Linux's by the same number
      case kDarwinIpv62292PktInfo:
      case kDarwinIpv6RecvPktInfo:
        return recv_cmsg_option(fd, a, get, IPPROTO_IPV6, kLinuxIpv6RecvPktInfo,
                                opt == kDarwinIpv62292PktInfo ? kRecvIpv62292Pkt : kRecvIpv6PktInfo,
                                kRecvIpv6PktInfo | kRecvIpv62292Pkt);
      case kDarwinIpv6PktInfo: {
        if (!get && a[3] && a[4] >= 20) {
          uint8_t pkt6[20];
          if (!copy_in(pkt6, a[3], 20)) return Sys::fail(d::EFAULT_);
          if (is_ipv6_link_scoped(pkt6)) {
            pkt6[2] = 0;
            pkt6[3] = 0;
          }
          uint32_t ifidx = 0;
          memcpy(&ifidx, pkt6 + 16, 4);
          ifidx = guest_ifindex_to_host(ifidx);
          memcpy(pkt6 + 16, &ifidx, 4);
          return host(setsockopt(fd, IPPROTO_IPV6, kLinuxIpv6PktInfo, pkt6, sizeof pkt6));
        }
        if (get && a[3] && a[4]) {
          socklen_t ulen = 0;
          if (!copy_in(&ulen, a[4], sizeof ulen)) return Sys::fail(d::EFAULT_);
          if (ulen >= 20) {
            uint8_t pkt6[20] = {};
            socklen_t plen = sizeof pkt6;
            if (getsockopt(fd, IPPROTO_IPV6, kLinuxIpv6PktInfo, pkt6, &plen) < 0)
              return Sys::fail(d::err(errno));
            if (plen >= 20) {
              uint32_t ifidx = 0;
              memcpy(&ifidx, pkt6 + 16, 4);
              if (ifidx != 0) {
                ifidx = host_ifindex_to_guest(ifidx);
                memcpy(pkt6 + 16, &ifidx, 4);
              }
            }
            socklen_t out_n = std::min<socklen_t>(ulen, plen);
            if (out_n && !copy_out(a[3], pkt6, out_n)) return Sys::fail(d::EFAULT_);
            if (!copy_out(a[4], &out_n, sizeof out_n)) return Sys::fail(d::EFAULT_);
            return Sys::ok();
          }
        }
        return recv_cmsg_option(fd, a, get, IPPROTO_IPV6, kLinuxIpv6RecvPktInfo,
                                kRecvIpv6PktInfo, kRecvIpv6PktInfo | kRecvIpv62292Pkt);
      }
      case 80:  // Darwin MCAST_JOIN_GROUP
      case 81:  // Darwin MCAST_LEAVE_GROUP
        return mcast_group_option(fd, get, opt == 80, a[3], a[4]);
      default: known = false; break;
    }
  } else {
    known = false;
  }
  if (!known) {
    // Unknown here: refused (logged), so the caller sees it is not supported and can take
    // another path. An option that only tunes the connection is listed above as advisory;
    // one whose effect a caller relies on (a multicast membership) needs a real mapping.
    ILOG(kMissing, "%ssockopt fd %d level %#x option %#x: refused", get ? "get" : "set", fd, darwin_level,
         darwin_opt);
    return Sys::fail(d::ENOPROTOOPT_);
  }
  if (uuid_policy) {
    constexpr socklen_t kUuidSize = 16;
    if (!get) {
      if (a[4] != kUuidSize) return Sys::fail(d::EINVAL_);
      uint8_t tmp[kUuidSize];
      if (!copy_in(tmp, a[3], kUuidSize)) return Sys::fail(d::EFAULT_);
      return Sys::ok();
    }
    socklen_t len = 0;
    if (!copy_in(&len, a[4], sizeof len)) return Sys::fail(d::EFAULT_);
    if (len < kUuidSize) return Sys::fail(d::EINVAL_);
    uint8_t zeros[kUuidSize] = {};
    len = kUuidSize;
    if (!copy_out(a[3], zeros, kUuidSize) || !copy_out(a[4], &len, sizeof len))
      return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (bytes_policy) {
    if (!get) {
      if (a[4] && !probe_read_guest(a[3], a[4])) return Sys::fail(d::EFAULT_);
      return Sys::ok();
    }
    socklen_t zero = 0;
    if (!copy_out(a[4], &zero, sizeof zero)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  // Darwin arm64 struct timeval has 32-bit tv_usec + 4-byte padding; Linux uses 64-bit tv_usec.
  struct DarwinTimeval { int64_t sec; int32_t usec; int32_t pad; };
  static_assert(sizeof(DarwinTimeval) == 16);
  if (is_timeval) {
    if (!get) {
      if (a[4] != sizeof(DarwinTimeval)) return Sys::fail(d::EINVAL_);
      DarwinTimeval dtv{};
      if (!copy_in(&dtv, a[3], sizeof dtv)) return Sys::fail(d::EFAULT_);
      timeval ltv{dtv.sec, dtv.usec};
      return host(setsockopt(fd, level, opt, &ltv, sizeof ltv));
    }
    socklen_t len = 0;
    if (!copy_in(&len, a[4], sizeof len)) return Sys::fail(d::EFAULT_);
    if (len < sizeof(DarwinTimeval)) return Sys::fail(d::EINVAL_);
    timeval ltv{};
    socklen_t llen = sizeof ltv;
    if (getsockopt(fd, level, opt, &ltv, &llen) < 0) return Sys::fail(d::err(errno));
    DarwinTimeval dtv{ltv.tv_sec, static_cast<int32_t>(ltv.tv_usec), 0};
    len = sizeof dtv;
    if (!copy_out(a[3], &dtv, sizeof dtv) || !copy_out(a[4], &len, sizeof len))
      return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (!get) return host_setsockopt_guest(fd, level, opt, a[3], a[4]);
  if (route_type) {
    socklen_t len = 0;
    if (!copy_in(&len, a[4], sizeof len)) return Sys::fail(d::EFAULT_);
    if (len < sizeof(int)) return Sys::fail(d::EINVAL_);
    int type = SOCK_RAW;
    len = sizeof type;
    if (!copy_out(a[3], &type, sizeof type) || !copy_out(a[4], &len, sizeof len))
      return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (out_if || policy) {
    socklen_t len = 0;
    if (!copy_in(&len, a[4], sizeof len)) return Sys::fail(d::EFAULT_);
    if (len < sizeof(int)) return Sys::fail(d::EINVAL_);
    int value = 0;
    if (policy) {
      value = 0;
    } else {
      // Network.framework associates a connected socket with its NECP path.
      sockaddr_storage peer{};
      socklen_t size = sizeof peer;
      if (!getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &size)) value = kInterfaceIndex;
      else if (errno != ENOTCONN) return Sys::fail(d::err(errno));
    }
    len = sizeof value;
    if (!copy_out(a[3], &value, sizeof value) || !copy_out(a[4], &len, sizeof len))
      return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  return host_getsockopt_guest(fd, level, opt, a[3], a[4]);
}

constexpr size_t kNecpParametersMax = 2048;  // XNU refuses a client with more (EINVAL)

// The process's NECP descriptors. Like XNU's necp_fd_data (bsd/net/necp_client.c),
// each open description owns its clients and flows. Its eventfd stays readable
// as long as any client has an unread result.
struct NecpClient {
  uint8_t id[16];
  bool read;
  bool offered;      // another process may claim it (necp_offer)
  uint16_t nparams;
  uint64_t claimer;  // the unique id of the process its creator delegated it to, or 0
  uint8_t params[kNecpParametersMax];
};
struct NecpFlow {
  uint8_t id[16], client[16];
};
// A duplicate can survive fork. Share the results and the eventfd counter's
// state across that fork, but keep descriptor numbers and flags process-local.
// An anonymous shared mapping is reclaimed with the last process mapping it.
// Only the pages actually used by these bounded tables are touched.
struct NecpState {
  shm::Lock lock;
  std::atomic<size_t> nclients{0};  // also sampled to decide whether to watch
  size_t nflows = 0;
  size_t noffered = 0;
  bool signalled = false;
  NetworkRoute route;
  uint32_t generation = 1;
  uint32_t dns_hash = 0;  // active host IPv4 DNS server list digest
  NecpClient client[4096];
  NecpFlow flow[16384];
  std::span<NecpClient> clients() { return {client, nclients.load()}; }
  std::span<NecpFlow> flows() { return {flow, nflows}; }

  NecpClient* find(const uint8_t* id) {
    for (const auto& f : flows())
      if (!memcmp(f.id, id, 16)) { id = f.client; break; }
    for (auto& c : clients())
      if (!memcmp(c.id, id, 16)) return &c;
    return nullptr;
  }

  // Drops a client with its flows. False: there is none.
  bool remove(const uint8_t* id) {
    auto all = clients();
    auto c = std::find_if(all.begin(), all.end(), [&](const auto& c) { return !memcmp(c.id, id, 16); });
    if (c == all.end()) return false;
    auto f = flows();
    nflows = std::remove_if(f.begin(), f.end(), [&](const auto& f) { return !memcmp(f.client, id, 16); }) - f.begin();
    noffered -= c->offered;
    std::move(c + 1, all.end(), c);
    nclients = all.size() - 1;
    return true;
  }

  void sync(int fd) {
    auto all = clients();
    bool unread = std::any_of(all.begin(), all.end(), [](const auto& c) { return !c.read; });
    if (unread == signalled) return;
    uint64_t count = 1;
    ssize_t n;
    do {
      n = unread ? write(fd, &count, sizeof count) : read(fd, &count, sizeof count);
    } while (n < 0 && errno == EINTR);
    if (n == sizeof count || (n < 0 && errno == EAGAIN)) signalled = unread;
  }
};

// The clients a process may claim from another (NECP_CLIENT_ACTION_CLAIM). Their creators'
// descriptors are out of the claimer's reach, so a client delegated to another process is
// also kept here, until its creator removes it or finds it claimed (necp_withdraw_claimed).
struct NecpOffers {
  struct Offer {
    int32_t creator;  // 0: free
    bool claimed;
    uint16_t nparams;
    uint64_t claimer;
    uint8_t id[16];
    uint8_t params[kNecpParametersMax];
  };
  shm::Lock lock;
  Offer offer[32];

  static NecpOffers& get() { return *static_cast<NecpOffers*>(proc::shared_slot("necp-offers", sizeof(NecpOffers))); }
  Offer* find(const uint8_t* id) {
    for (auto& o : offer)
      if (o.creator && !memcmp(o.id, id, 16)) return &o;
    return nullptr;
  }
};
static_assert(sizeof(NecpOffers) <= 72 * 1024);  // its slot (proc::init_first)

// False: no room. An offer whose creator died with its descriptors open is free again.
bool necp_offer(const NecpClient& c) {
  auto& offers = NecpOffers::get();
  shm::Hold hold(offers.lock);
  for (auto& o : offers.offer) {
    if (o.creator && proc::host_pid_of(o.creator) > 0) continue;
    o.claimed = false;
    o.nparams = c.nparams;
    o.claimer = c.claimer;
    memcpy(o.id, c.id, 16);
    memcpy(o.params, c.params, c.nparams);
    o.creator = proc::self_pid();
    return true;
  }
  return false;
}

// Ends an offer with the client it is for. A forked child that shares the descriptor closes
// its own: the offer stays the creator's.
void necp_withdraw(const uint8_t* id) {
  auto& offers = NecpOffers::get();
  shm::Hold hold(offers.lock);
  if (auto* o = offers.find(id); o && o->creator == proc::self_pid()) o->creator = 0;
}

// A claimed client has left its creator's descriptor, and its unread result with it. The
// claimer cannot take it out of there, so the creator does before it looks at its clients
// again, and when its timer samples the route (every three seconds); XNU's claimer does at
// once. `state` is locked; `fd` is one of its descriptors.
void necp_withdraw_claimed(NecpState& state, int fd) {
  if (!state.noffered) return;
  auto& offers = NecpOffers::get();
  bool withdrawn = false;
  {
    shm::Hold hold(offers.lock);
    for (size_t i = 0; i < state.nclients;) {
      const auto& c = state.client[i];
      auto* o = c.offered ? offers.find(c.id) : nullptr;
      if (!o || !o->claimed) {
        ++i;
        continue;
      }
      o->creator = 0;
      state.remove(o->id);
      withdrawn = true;
    }
  }
  if (withdrawn) state.sync(fd);
}

struct NecpDescriptor {
  struct Fd {
    int number;
    bool clofork;
    bool fileport = false;
    bool operator==(int fd) const { return number == fd; }
  };
  struct Unmap {
    void operator()(NecpState* state) const {
      if (state->noffered)
        for (const auto& c : state->clients())
          if (c.offered) necp_withdraw(c.id);
      munmap(state, sizeof *state);
    }
  };
  std::vector<Fd> fds;
  std::unique_ptr<NecpState, Unmap> state;
};
std::mutex g_necp_lock;
std::vector<NecpDescriptor> g_necp;
std::atomic<bool> g_has_necp{false};
int g_route_source = -1;
bool g_retry_route_watch = false;  // optional: started without network-v4
bool g_poll_route_reads = false;  // guarded by g_necp_lock

NecpDescriptor* necp_descriptor(int fd) {
  for (auto& desc : g_necp)
    if (std::find(desc.fds.begin(), desc.fds.end(), fd) != desc.fds.end()) return &desc;
  return nullptr;
}

// NetworkLink holds an exclusive POSIX lock on network-dns.lock while its
// ConnectivityManager callbacks are registered. If the Android panel exits
// while the guest outlives it, the OS immediately releases the lock so stale
// network-dns snapshots never override a later network or Private DNS change.
bool dns_publisher_alive() {
  char lock_path[path::kMax + 32];
  int llen = snprintf(lock_path, sizeof lock_path, "%s/../network-dns.lock", path::root());
  if (llen < 0 || static_cast<size_t>(llen) >= sizeof lock_path) return false;
  int fd = open(lock_path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct flock fl{};
  fl.l_type = F_RDLCK;
  fl.l_whence = SEEK_SET;
  fl.l_start = 0;
  fl.l_len = 0;
  bool alive = fcntl(fd, F_GETLK, &fl) == 0 && fl.l_type == F_WRLCK;
  close(fd);
  return alive;
}

// Verify that the published network-v4 snapshot matches the active IPv4 source
// so a network handover before NetworkLink runs cannot expose the previous
// network's plaintext DNS resolvers. When network-v4 is empty (IPv6-only
// cellular with a stacked 464XLAT CLAT link), accept only the RFC 7335 CLAT
// source prefix 192.0.0.0/29.
bool network_v4_matches_source() {
  uint32_t src = net_ipv4_source();
  if (src == 0) return false;
  char v4_path[path::kMax + 32];
  int vlen = snprintf(v4_path, sizeof v4_path, "%s/../network-v4", path::root());
  if (vlen < 0 || static_cast<size_t>(vlen) >= sizeof v4_path) return false;
  FILE* f = fopen(v4_path, "rb");
  if (!f) return false;
  uint32_t rec[4];
  bool saw_any = false;
  bool matched = false;
  while (fread(rec, sizeof rec, 1, f) == 1) {
    saw_any = true;
    if (rec[0] == src) {
      matched = true;
      break;
    }
  }
  fclose(f);
  if (matched) return true;
  return !saw_any && (ntohl(src) & 0xFFFFFFF8u) == 0xC0000000u;
}

// NetworkLink atomically renames network-v4 into place, including when
// Android loses its default network. Watch the containing directory, not
// the replaced inode. The kevent timer thread also samples the route in
// case the panel is absent or has stopped publishing.
size_t read_host_dns4_list(uint32_t out[4]) {
  if (!dns_publisher_alive() || !network_v4_matches_source()) return 0;
  size_t n = 0;
  char dns_path[path::kMax + 32];
  int dlen = snprintf(dns_path, sizeof dns_path, "%s/../network-dns", path::root());
  if (dlen < 0 || static_cast<size_t>(dlen) >= sizeof dns_path) return 0;
  FILE* f = fopen(dns_path, "r");
  if (!f) return 0;
  char line[128];
  while (n < 4 && fgets(line, sizeof line, f)) {
    char ip[96];
    if (sscanf(line, " %95s", ip) != 1) continue;
    in_addr v4{};
    if (inet_pton(AF_INET, ip, &v4) != 1) continue;
    uint32_t h = ntohl(v4.s_addr);
    if (h == 0 || (h >> 24) == 127) continue;
    bool dup = false;
    for (size_t i = 0; i < n; ++i)
      if (out[i] == v4.s_addr) { dup = true; break; }
    if (!dup) out[n++] = v4.s_addr;
  }
  fclose(f);
  return n;
}

uint32_t host_dns4_hash() {
  uint32_t addrs[4] = {};
  size_t n = read_host_dns4_list(addrs);
  uint32_t h = 2166136261u ^ static_cast<uint32_t>(n);
  for (size_t i = 0; i < n; ++i) {
    h ^= addrs[i];
    h *= 16777619u;
  }
  return h;
}

void start_route_watch() {
  if (g_route_source >= 0) return;
  std::string home = std::string(path::root()) + "/..";
  int fd = -1;
  // A retry watch can exist before a usable route snapshot. Keep the existing
  // on-read fallback for its lifetime, including later snapshot withdrawals.
  g_poll_route_reads = access((home + "/network-v4").c_str(), F_OK) != 0;
  if (!g_poll_route_reads || access((home + "/network-dns").c_str(), F_OK) == 0) {
    // The timer and its lazy epoll descriptor take priority over a retry watch.
    if (g_poll_route_reads) kevent::watch_network(-1);
    fd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    // Leave one descriptor for the live UDP source probe.
    if (fd >= 0 && g_poll_route_reads) {
      int spare = fcntl(fd, F_DUPFD_CLOEXEC, 0);
      if (spare < 0) {
        close(fd);
        fd = -1;
      } else close(spare);
    }
    if (fd >= 0 && inotify_add_watch(fd, home.c_str(), IN_MOVED_TO | IN_DELETE) < 0) {
      close(fd);
      fd = -1;
    }
  }
  if (kevent::watch_network(fd)) {
    g_route_source = fd;
    g_retry_route_watch = g_poll_route_reads && fd >= 0;
  }
  else {
    if (fd >= 0) close(fd);
    ILOG(kMissing, "necp: cannot watch network changes");
  }
}

bool have_clients() {
  return std::any_of(g_necp.begin(), g_necp.end(), [](const auto& d) { return d.state->nclients != 0; });
}

void stop_unused_route_watch() {
  if (have_clients() || g_route_source < 0) return;
  close(g_route_source);
  g_route_source = -1;
}

// A route lookup that fails once (Android moving the default network between Wi-Fi and
// mobile data, a netd rule update) would mark every NECP path unsatisfied, and Safari shows
// "not connected to the Internet" for a page it was loading. A route seen in the last 15
// seconds still counts; past that the network is down.
constexpr uint64_t kRouteGraceTicks = 15ull * commpage::kFrequency;
uint64_t g_route_last_up = 0;      // guarded by g_necp_lock
NetworkRoute g_route_last;       // guarded by g_necp_lock
bool g_route_seen_up = false;      // guarded by g_necp_lock

void refresh_route() {
  auto route = network_route();
  // A later open can consume the probe's last slot. Only the optional
  // retry watch yields; resample before applying the existing route grace.
  if (!route.addr && g_retry_route_watch && g_route_source >= 0 && (errno == EMFILE || errno == ENFILE)) {
    close(g_route_source);
    g_route_source = -1;
    g_retry_route_watch = false;
    route = network_route();
  }
  const uint64_t now = commpage::absolute_time();
  if (route.addr) {
    g_route_seen_up = true;
    g_route_last_up = now;
    g_route_last = route;
  } else if (g_route_seen_up) {
    const bool recent = now >= g_route_last_up && now - g_route_last_up < kRouteGraceTicks;
    ILOG(kMissing, "necp: no IPv4 route%s", recent ? ", seen recently: still up" : "");
    if (recent) route = g_route_last;
    else {
      g_route_seen_up = false;
      g_route_last = {};
    }
  }
  // Preserve main's DNS-only changes, and notify same-address transport/cost changes too.
  const uint32_t dns_hash = route.routed() ? host_dns4_hash() : 0;
  uint32_t generation = 0;
  bool changed = false;
  for (auto& desc : g_necp) {
    auto& state = *desc.state;
    shm::Hold hold(state.lock);
    necp_withdraw_claimed(state, desc.fds.front().number);
    bool different = state.route != route || state.dns_hash != dns_hash;
    changed |= different || (generation && generation != state.generation);
    generation = std::max(generation, state.generation + different);
  }
  if (!changed) return;
  for (auto& desc : g_necp) {
    auto& state = *desc.state;
    shm::Hold hold(state.lock);
    if (state.generation > generation ||
        (state.route == route && state.dns_hash == dns_hash && state.generation == generation)) continue;
    state.route = route;
    state.dns_hash = dns_hash;
    state.generation = generation;
    for (auto& c : state.clients()) c.read = false;
    state.sync(desc.fds.front().number);
  }
}

Sys necp_open() {
  int fd = -1;
  bool was_open = false;
  {
    std::lock_guard<std::mutex> lock(g_necp_lock);
    fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
    if (fd < 0) return host(fd);
    void* p = mmap(nullptr, sizeof(NecpState), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) {
      int error = errno;
      close(fd);
      return Sys::fail(d::err(error));
    }
    auto& desc = g_necp.emplace_back();
    desc.state.reset(new (p) NecpState);
    desc.fds.push_back({fd, true});
    was_open = g_has_necp.exchange(true, std::memory_order_acq_rel);
  }
  if (!was_open) kevent::wake_timers();
  return Sys::ok(static_cast<uint64_t>(fd));
}

// Fixed RFC 4122 UUID for en0's SystemConfig/DNSAgent resolver config netagent.
constexpr uint8_t kDnsAgentUuid[16] = {
    0x69, 0x64, 0x72, 0x6f, 0x69, 0x64, 0x44, 0x4e,
    0x93, 0x41, 0x67, 0x65, 0x6e, 0x74, 0x00, 0x01,
};

// Serializes the nw_resolver_config plist carried by en0's SystemConfig/DNSAgent netagent
// (Class=0 default, Protocol=0 plain DNS, InterfaceName=en0, NameServers=[...]).
size_t format_dns_agent_plist(char* out, size_t cap) {
  uint32_t addrs[4] = {};
  size_t n = read_host_dns4_list(addrs);
  size_t pos = 0;
  auto append = [&](const char* s) {
    if (pos >= cap) return;
    int w = snprintf(out + pos, cap - pos, "%s", s);
    if (w > 0) pos += std::min(static_cast<size_t>(w), cap - pos - 1);
  };
  append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
         "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" "
         "\"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">"
         "<plist version=\"1.0\"><dict>"
         "<key>Class</key><integer>0</integer>"
         "<key>Protocol</key><integer>0</integer>"
         "<key>InterfaceName</key><string>en0</string>"
         "<key>NameServers</key><array>");
  if (n == 0) {
    append("<string>127.0.0.1</string>");
  } else {
    for (size_t i = 0; i < n; ++i) {
      char ip[INET_ADDRSTRLEN];
      if (!inet_ntop(AF_INET, &addrs[i], ip, sizeof ip)) continue;
      append("<string>");
      append(ip);
      append("</string>");
    }
  }
  append("</array></dict></plist>");
  return pos;
}

// A client's result in XNU's order (necp_update_client_result): its flags, its id, the
// policy result, then, with a route, the interface it routes through, the effective MTU,
// en0's DNS config netagent, and that interface again, as its generation and index.
// TLVs have a one-byte type and a 32-bit length.
size_t necp_result(const uint8_t* id, bool up, uint32_t generation, uint8_t* out) {
  size_t n = 0;
  auto put = [&](uint8_t type, const void* value, uint32_t length) {
    out[n] = type;
    memcpy(out + n + 1, &length, 4);
    memcpy(out + n + 5, value, length);
    n += 5 + length;
  };
  auto put32 = [&](uint8_t type, uint32_t value) { put(type, &value, 4); };
  put32(7, up ? 0x100024u : 0u);  // FLAGS: HAS_IPV4 | SATISFIED | IS_GLOBAL_INTERNET
  put(1, id, 16);             // CLIENT_ID
  put32(2, 1);                // POLICY_RESULT: pass
  if (up) {
    put32(5, kInterfaceIndex);  // INTERFACE_INDEX
    put32(10, 1500);            // EFFECTIVE_MTU
    struct {
      uint32_t generation;
      uint8_t uuid[16];
    } agent{generation, {}};
    static_assert(sizeof(agent) == 20);
    memcpy(agent.uuid, kDnsAgentUuid, sizeof kDnsAgentUuid);
    put(6, &agent, sizeof agent);                             // NECP_CLIENT_RESULT_NETAGENT
    const uint32_t iface[2] = {generation, kInterfaceIndex};  // INTERFACE: generation, index
    put(8, iface, sizeof iface);
  }
  return n;
}
constexpr size_t kNecpResultMax = 3 * 5 + 16 + 4 + 4 + 4 * 5 + 4 + 4 + 20 + 8;

// The process a client's parameters delegate it to: NECP_CLIENT_PARAMETER_DELEGATED_UPID, its
// unique id. 0: none. A value shorter than the id is not one, as in XNU.
uint64_t necp_delegated_to(const uint8_t* params, size_t size) {
  constexpr uint8_t kDelegatedUpid = 210;
  uint64_t upid = 0;
  uint32_t length;
  for (size_t at = 0; at + 5 <= size; at += 5 + length) {
    memcpy(&length, params + at + 1, 4);
    if (length > size - at - 5) break;
    if (params[at] == kDelegatedUpid && length >= sizeof upid) memcpy(&upid, params + at + 5, sizeof upid);
  }
  return upid;
}

// NECP_CLIENT_ACTION_CLAIM: takes over a client that was delegated to this process, from
// another of its descriptors, with its flows and its result as unread or read as it was, or
// from another process, where nothing has read it yet. It is gone from where it was.
// g_necp_lock is held.
Sys necp_claim(NecpDescriptor& to, const uint8_t* id) {
  const uint64_t self = static_cast<uint64_t>(proc::self_pid());
  auto& state = *to.state;
  if (state.nclients == std::size(state.client)) return Sys::fail(d::ENOMEM_);
  NecpClient client{};
  std::vector<NecpFlow> flows;
  bool found = false;
  for (auto& desc : g_necp) {
    auto& from = *desc.state;
    shm::Hold hold(from.lock);
    auto all = from.clients();
    auto c = std::find_if(all.begin(), all.end(), [&](const auto& c) { return !memcmp(c.id, id, 16); });
    if (c == all.end()) continue;
    if (c->claimer != self) return Sys::fail(d::ENOENT_);
    client = *c;
    for (const auto& f : from.flows())
      if (!memcmp(f.client, id, 16)) flows.push_back(f);
    from.remove(client.id);
    from.sync(desc.fds.front().number);
    // On a descriptor the creator shares with this process (across fork), so also offered:
    // the claim uses the offer up, as one through the offers would.
    if (client.offered) {
      auto& offers = NecpOffers::get();
      shm::Hold held(offers.lock);
      if (auto* o = offers.find(id)) o->creator = 0;
      client.offered = false;
    }
    found = true;
    break;
  }
  if (!found) {
    auto& offers = NecpOffers::get();
    shm::Hold hold(offers.lock);
    auto* o = offers.find(id);
    if (!o || o->claimed || o->claimer != self || proc::host_pid_of(o->creator) <= 0) return Sys::fail(d::ENOENT_);
    o->claimed = true;
    memcpy(client.id, id, 16);
    client.claimer = self;
    client.nparams = o->nparams;
    memcpy(client.params, o->params, o->nparams);
  }
  start_route_watch();  // subscribe before sampling
  refresh_route();
  shm::Hold hold(state.lock);
  state.client[state.nclients] = client;
  ++state.nclients;
  for (const auto& f : flows)
    if (state.nflows < std::size(state.flow)) state.flow[state.nflows++] = f;
  state.sync(to.fds.front().number);
  return Sys::ok();
}

Sys necp_action(const uint64_t* a) {
  const int fd = static_cast<int>(a[0]);
  std::lock_guard<std::mutex> lock(g_necp_lock);
  auto* owner = necp_descriptor(fd);
  if (!owner) return Sys::fail(fcntl(fd, F_GETFD) < 0 ? d::EBADF_ : d::err(ENODEV));
  const uint64_t id_addr = a[2], id_len = a[3], buf_addr = a[4];
  size_t size = a[5];
  if (id_addr && id_len && !vm::range_in_guest(id_addr, id_len)) return Sys::fail(d::EFAULT_);
  if (size && !vm::range_in_guest(buf_addr, size)) return Sys::fail(d::EFAULT_);
  if (a[1] == 8) {  // COPY_AGENT (struct netagent, XNU bsd/net/network_agent.h)
    struct NetAgentHeader {
      uint8_t uuid[16];
      char domain[32];
      char type[32];
      char desc[128];
      uint32_t flags;
      uint32_t data_size;
    };
    static_assert(sizeof(NetAgentHeader) == 216);
    if (!id_addr || id_len != 16 || !buf_addr || !size) return Sys::fail(d::EINVAL_);
    uint8_t req_uuid[16] = {};
    if (!copy_in(req_uuid, id_addr, sizeof req_uuid)) return Sys::fail(d::EFAULT_);
    auto& state = *owner->state;
    if (!state.nclients || g_route_source < 0) refresh_route();
    bool up = false;
    {
      shm::Hold hold(state.lock);
      up = state.route.routed();
    }
    if (!up || memcmp(req_uuid, kDnsAgentUuid, sizeof kDnsAgentUuid) != 0) return Sys::fail(d::ENOENT_);
    char plist[640];
    const size_t data_len = format_dns_agent_plist(plist, sizeof plist);
    const size_t total = sizeof(NetAgentHeader) + data_len;
    if (size < total) return Sys::fail(d::EINVAL_);
    NetAgentHeader hdr{};
    memcpy(hdr.uuid, kDnsAgentUuid, sizeof kDnsAgentUuid);
    snprintf(hdr.domain, sizeof hdr.domain, "SystemConfig");
    snprintf(hdr.type, sizeof hdr.type, "DNSAgent");
    snprintf(hdr.desc, sizeof hdr.desc, "DNS Agent");
    hdr.flags = 0x3u;  // NETAGENT_FLAG_REGISTERED | NETAGENT_FLAG_ACTIVE
    hdr.data_size = static_cast<uint32_t>(data_len);
    if (!copy_out(buf_addr, &hdr, sizeof hdr) || !copy_out(buf_addr + sizeof hdr, plist, data_len))
      return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (a[1] == 9) {  // COPY_INTERFACE
    // struct necp_interface_details (XNU bsd/net/necp.h): the name is IFXNAMSIZ (24) bytes.
    // type is the functional type (IFRTYPE_FUNCTIONAL_*: 1 loopback, 3 Wi-Fi).
    struct Interface {
      char name[24];
      uint32_t index, generation, type, delegate, flags, mtu;
    };
    static_assert(sizeof(Interface) == 48);
    if (!id_addr || id_len != 4 || size < sizeof(Interface)) return Sys::fail(d::EINVAL_);
    uint32_t req_index = 0;
    if (!copy_in(&req_index, id_addr, sizeof req_index)) return Sys::fail(d::EFAULT_);
    Interface iface{};
    if (req_index == kInterfaceIndex) {
      auto& state = *owner->state;
      if (!state.nclients || g_route_source < 0) refresh_route();
      shm::Hold hold(state.lock);
      const bool cp = static_cast<bool>(wifi::carplay_link());
      uint32_t flags = (cp || state.route.routed()) ? 0x1400u : 0u;
      if (!cp && state.route.expensive()) flags |= 1;
      uint32_t ftype = cp ? 3u : state.route.functional_type();
      iface = {"en0", kInterfaceIndex, state.generation, ftype, 0, flags, 1500};
    }
    else if (req_index == 1) iface = {"lo0", 1, 1, 1, 0, 0, 16384};
    else return Sys::fail(d::ENOENT_);
    if (!copy_out(buf_addr, &iface, sizeof iface) ||
        (size > sizeof iface && !zero_guest(buf_addr + sizeof iface, size - sizeof iface)))
      return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  const uint64_t action = a[1];
  const bool copy = action == 4 || action == 16 || action == 26;
  static constexpr uint8_t wildcard[16]{};
  // A copy without an id is the wildcard; one with an id of another length is ERANGE.
  if (copy && id_addr && id_len != 16) return Sys::fail(d::ERANGE_);
  if (!copy && (!id_addr || id_len != 16)) return Sys::fail(d::EINVAL_);
  uint8_t req_id[16] = {};
  if (action != 1 && id_addr && !copy_in(req_id, id_addr, sizeof req_id))
    return Sys::fail(d::EFAULT_);
  const uint8_t* want = id_addr ? req_id : wildcard;
  if (action == 19) return necp_claim(*owner, req_id);  // CLAIM

  auto& state = *owner->state;
  if (action == 1) {
    if (!size || size > kNecpParametersMax) return Sys::fail(d::EINVAL_);
    start_route_watch();  // subscribe before sampling
    refresh_route();
  } else if (copy && (action == 4 || g_route_source < 0 || g_poll_route_reads)) {
    refresh_route();
  }
  shm::Hold hold(state.lock);
  necp_withdraw_claimed(state, fd);
  auto clients = state.clients();
  auto flows = state.flows();
  Sys result = Sys::ok();
  switch (action) {
    case 1: {  // ADD
      if (clients.size() == std::size(state.client)) return Sys::fail(d::ENOMEM_);
      NecpClient c{};
      if (!fill_random(c.id, 16)) return Sys::fail(d::EIO_);
      c.id[9] &= ~1;
      c.nparams = static_cast<uint16_t>(size);
      if (!copy_in(c.params, buf_addr, size)) return Sys::fail(d::EFAULT_);
      c.claimer = necp_delegated_to(c.params, size);
      if (c.claimer && c.claimer != static_cast<uint64_t>(proc::self_pid())) {
        // XNU's PRIV_NET_PRIVILEGED_SOCKET_DELEGATE: root, or this entitlement.
        char value[8];
        if (proc::cred().euid != 0 &&
            !trap::entitlement(g_exe_path, "com.apple.private.network.socket-delegate", value, sizeof value))
          return Sys::fail(d::EPERM_);
        if (!necp_offer(c)) return Sys::fail(d::ENOMEM_);
        c.offered = true;
        ++state.noffered;
      }
      if (!copy_out(id_addr, c.id, 16)) {
        if (c.offered) {
          necp_withdraw(c.id);
          --state.noffered;
        }
        return Sys::fail(d::EFAULT_);
      }
      state.client[clients.size()] = c;
      state.nclients = clients.size() + 1;
      break;
    }
    case 2: {  // REMOVE
      auto c = std::find_if(clients.begin(), clients.end(), [&](const auto& c) { return !memcmp(c.id, req_id, 16); });
      if (c == clients.end()) return Sys::fail(d::ENOENT_);
      if (c->offered) necp_withdraw(c->id);
      state.remove(c->id);
      stop_unused_route_watch();
      break;
    }
    case 3: {  // COPY_PARAMETERS
      if (!size || !buf_addr) return Sys::fail(d::EINVAL_);
      const auto* c = state.find(req_id);
      if (!c) return Sys::fail(d::ENOENT_);
      if (size < c->nparams) return Sys::fail(d::EINVAL_);
      if (!copy_out(buf_addr, c->params, c->nparams)) return Sys::fail(d::EFAULT_);
      result = Sys::ok(c->nparams);
      break;
    }
    case 18:  // REMOVE_FLOW
      state.nflows = std::remove_if(flows.begin(), flows.end(),
          [&](const auto& f) { return !memcmp(f.id, req_id, 16); }) - flows.begin();
      break;
    case 4: case 16: case 26: {  // COPY_RESULT, COPY_UPDATED_RESULT(_FINAL)
      if (!size || !buf_addr) return Sys::fail(d::EINVAL_);
      NecpClient* c = nullptr;
      if (!memcmp(want, wildcard, 16)) {
        for (auto& x : clients)
          if (!x.read) { c = &x; break; }
      } else {
        c = state.find(want);
      }
      if (!c) return Sys::fail(d::ENOENT_);
      if (action != 4 && c->read) return Sys::ok();  // nothing new
      uint8_t out[kNecpResultMax];
      size_t n = necp_result(c->id, state.route.routed(), state.generation, out);
      if (size < n) {
        if (action == 26) c->read = true;
        state.sync(fd);
        return Sys::fail(d::EINVAL_);
      }
      if (!copy_out(buf_addr, out, n)) return Sys::fail(d::EFAULT_);
      c->read = true;
      result = Sys::ok(n);
      break;
    }
    case 17: {  // ADD_FLOW
      if (size < 36) return Sys::fail(d::EINVAL_);
      auto* client = state.find(req_id);
      if (!client) return Sys::fail(d::ENOENT_);
      if (flows.size() == std::size(state.flow)) return Sys::fail(d::ENOMEM_);
      uint8_t fid[16];
      if (!fill_random(fid, 16)) return Sys::fail(d::EIO_);
      fid[9] |= 1;  // a flow's id
      if (!copy_out(buf_addr + 16, fid, 16)) return Sys::fail(d::EFAULT_);
      NecpFlow f{};
      memcpy(f.id, fid, 16);
      memcpy(f.client, client->id, 16);
      state.flow[state.nflows++] = f;
      break;
    }
    default: return Sys::fail(d::ENOTSUP_);
  }
  state.sync(fd);
  return result;
}
// Minimal RFC 1035 IPv4 A-record fallback for an unreachable Android resolver socket
// or a plain Linux host without that socket and without static glibc NSS.
void resolve4_linux_dns(const char* name, size_t name_len, uint8_t* out, size_t cap, size_t* len) {
  // A fully qualified name can have a final dot after its 253 characters.
  if (name_len && name[name_len - 1] == '.') --name_len;
  if (cap < 4 || name_len == 0 || name_len > 253) return;
  char host[256];
  memcpy(host, name, name_len);
  host[name_len] = 0;
  in_addr literal{};
  if (inet_pton(AF_INET, host, &literal) == 1) {
    memcpy(out, &literal, 4);
    *len = 4;
    return;
  }

  struct Nameserver {
    sockaddr_storage addr{};
    socklen_t len = 0;
    int family = AF_UNSPEC;
  };
  Nameserver servers[4];
  int nservers = 0;
  auto add_server = [&](const char* ip_in) {
    if (nservers >= 4) return;
    char ip[96];
    snprintf(ip, sizeof ip, "%s", ip_in);
    in_addr v4{};
    if (inet_pton(AF_INET, ip, &v4) == 1) {
      auto* sa = reinterpret_cast<sockaddr_in*>(&servers[nservers].addr);
      sa->sin_family = AF_INET;
      sa->sin_port = htons(53);
      sa->sin_addr = v4;
      servers[nservers].len = sizeof(sockaddr_in);
      servers[nservers].family = AF_INET;
      ++nservers;
      return;
    }
    uint32_t scope = 0;
    if (char* pct = strchr(ip, '%')) {
      *pct = 0;
      scope = dns_scope_id(pct + 1);
      if (!scope) return;
    }
    in6_addr v6{};
    if (inet_pton(AF_INET6, ip, &v6) == 1) {
      auto* sa6 = reinterpret_cast<sockaddr_in6*>(&servers[nservers].addr);
      sa6->sin6_family = AF_INET6;
      sa6->sin6_port = htons(53);
      sa6->sin6_addr = v6;
      sa6->sin6_scope_id = scope;
      servers[nservers].len = sizeof(sockaddr_in6);
      servers[nservers].family = AF_INET6;
      ++nservers;
    }
  };
  // An empty app-published list also carries policy (offline or Private DNS),
  // and a stale file left after panel exit must not override Private DNS either.
  // Only a standalone root without the app's file uses /etc/resolv.conf.
  char dns_path[path::kMax + 32];
  int dlen = snprintf(dns_path, sizeof dns_path, "%s/../network-dns", path::root());
  if (dlen < 0 || static_cast<size_t>(dlen) >= sizeof dns_path) return;
  if (access(dns_path, F_OK) == 0) {
    if (dns_publisher_alive()) {
      if (FILE* f = fopen(dns_path, "r")) {
        char line[128];
        while (nservers < 4 && fgets(line, sizeof line, f)) {
          char ip[96];
          if (sscanf(line, " %95s", ip) == 1) add_server(ip);
        }
        fclose(f);
      }
    }
  } else if (errno == ENOENT) {
    if (FILE* f = fopen("/etc/resolv.conf", "r")) {
      char line[256];
      while (nservers < 4 && fgets(line, sizeof line, f)) {
        char ip[96];
        if (sscanf(line, " nameserver %95s", ip) != 1) continue;
        add_server(ip);
      }
      fclose(f);
    }
  }
  if (nservers == 0) return;

  uint8_t pkt[512];
  uint16_t txid = 0;
  if (!fill_random(reinterpret_cast<uint8_t*>(&txid), sizeof txid)) return;
  memset(pkt, 0, 12);
  pkt[0] = static_cast<uint8_t>(txid >> 8);
  pkt[1] = static_cast<uint8_t>(txid & 0xff);
  pkt[2] = 0x01;  // RD = 1
  pkt[5] = 0x01;  // QDCOUNT = 1
  size_t qlen = 12;
  const char* p = host;
  while (*p) {
    const char* dot = strchr(p, '.');
    size_t l = dot ? static_cast<size_t>(dot - p) : strlen(p);
    if (l == 0) { if (!dot) break; p = dot + 1; continue; }
    if (l > 63 || qlen + 1 + l + 5 > sizeof pkt) return;
    pkt[qlen++] = static_cast<uint8_t>(l);
    memcpy(pkt + qlen, p, l);
    qlen += l;
    if (!dot) break;
    p = dot + 1;
  }
  pkt[qlen++] = 0;
  pkt[qlen++] = 0; pkt[qlen++] = 1;  // QTYPE = A
  pkt[qlen++] = 0; pkt[qlen++] = 1;  // QCLASS = IN

  auto skip_name = [](const uint8_t* buf, size_t blen, size_t off) -> size_t {
    for (int hops = 0; hops < 64 && off < blen; ++hops) {
      uint8_t b = buf[off];
      if (b == 0) return off + 1;
      if ((b & 0xc0) == 0xc0) return (off + 2 <= blen) ? off + 2 : blen + 1;
      off += 1 + b;
    }
    return blen + 1;
  };

  auto question_matches = [&](const uint8_t* resp, size_t rlen) -> bool {
    if (rlen < qlen) return false;
    // Compare QNAME labels case-insensitively and QTYPE/QCLASS exactly.
    size_t off = 12;
    while (off < qlen - 4) {
      uint8_t lbl = pkt[off];
      if (resp[off] != lbl) return false;
      ++off;
      if (lbl == 0) break;
      if (off + lbl > qlen - 4) return false;
      for (uint8_t k = 0; k < lbl; ++k) {
        if (tolower(static_cast<unsigned char>(resp[off + k])) !=
            tolower(static_cast<unsigned char>(pkt[off + k])))
          return false;
      }
      off += lbl;
    }
    return off == qlen - 4 && memcmp(resp + off, pkt + off, 4) == 0;
  };

  for (int s = 0; s < nservers && *len == 0; ++s) {
    int fd = socket(servers[s].family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) continue;
    timeval tv{3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    uint8_t resp[512];
    ssize_t r = -1;
    if (connect(fd, reinterpret_cast<const sockaddr*>(&servers[s].addr), servers[s].len) == 0 &&
        send(fd, pkt, qlen, MSG_NOSIGNAL) == static_cast<ssize_t>(qlen)) {
      r = recv(fd, resp, sizeof resp, 0);
    }
    close(fd);
    if (r < 12) continue;
    size_t rlen = static_cast<size_t>(r);
    if (resp[0] != pkt[0] || resp[1] != pkt[1]) continue;
    if ((resp[2] & 0x80) == 0) continue;  // QR must be response (1)
    if ((resp[2] & 0x78) != 0) continue;  // OPCODE must be QUERY (0)
    if ((resp[2] & 0x02) != 0) continue;  // TC truncated
    if ((resp[3] & 0x0f) != 0) continue;  // RCODE != NOERROR
    uint16_t qd = static_cast<uint16_t>((resp[4] << 8) | resp[5]);
    uint16_t an = static_cast<uint16_t>((resp[6] << 8) | resp[7]);
    if (qd != 1 || !question_matches(resp, rlen)) continue;
    size_t off = qlen;
    for (uint16_t i = 0; i < an && off < rlen && *len + 4 <= cap; ++i) {
      off = skip_name(resp, rlen, off);
      if (off + 10 > rlen) break;
      uint16_t rtype = static_cast<uint16_t>((resp[off] << 8) | resp[off + 1]);
      uint16_t rclass = static_cast<uint16_t>((resp[off + 2] << 8) | resp[off + 3]);
      uint16_t rdlen = static_cast<uint16_t>((resp[off + 8] << 8) | resp[off + 9]);
      off += 10;
      if (off + rdlen > rlen) break;
      if (rtype == 1 && rclass == 1 && rdlen == 4) {
        memcpy(out + *len, resp + off, 4);
        *len += 4;
      }
      off += rdlen;
    }
  }
}
}  // namespace

bool net_loopback(const sockaddr_storage& addr) { return loopback(addr); }

bool net_multipath(int fd) { return is_multipath_fd(fd); }

bool stale_carplay_socket(int fd) {
  if (!g_has_carplay_sockets.load(std::memory_order_acquire)) return false;
  auto meta = socket_meta(fd, false);
  uint64_t scope = meta ? meta->carplay.load(std::memory_order_acquire) : 0;
  return scope && (scope == kCarPlayBlocked || scope != carplay_scope(wifi::carplay_link()));
}

// Called only when the watched fd goes away. Search after meta_close,
// under the Wi-Fi lock, so concurrent closes cannot hand the watch back
// to an already closed alias. Includes duplicates made before the bind.
int carplay_socket_alias(int closing, dev_t dev, ino_t ino) {
  std::lock_guard<std::mutex> hold(g_meta_lock);
  for (size_t i = 0; i < g_fd_meta.size(); ++i) {
    int fd = static_cast<int>(i);
    if (fd == closing || !g_fd_meta[i] || !g_fd_meta[i]->carplay.load()) continue;
    struct stat st{};
    if (!fstat(fd, &st) && st.st_dev == dev && st.st_ino == ino) return fd;
  }
  return -1;
}

bool net_route_fd(int fd) {
  if (!g_has_routes) return false;
  sockaddr_un local{}, peer{};
  socklen_t len = sizeof local, n = sizeof peer;
  return getsockname(fd, reinterpret_cast<sockaddr*>(&local), &len) == 0 &&
         local.sun_family == AF_UNIX && len > offsetof(sockaddr_un, sun_path) + 1 &&
         len <= sizeof local && !local.sun_path[0] &&
         getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &n) == 0 && n == len &&
         !memcmp(&local, &peer, len);
}

// write and writev are sends too. Keep the whole vector in one datagram and
// leave the descriptor's blocking mode alone for reads and other holders.
Sys net_dgram_write(int fd, iovec* iov, int count) {
  if (stale_carplay_socket(fd)) return Sys::fail(d::err(ENETUNREACH));
  msghdr msg{};
  msg.msg_iov = iov;
  msg.msg_iovlen = count;
  const SocketSendMode send_mode = prepare_socket_send(fd, 0, true);
  long r = sendmsg(fd, &msg, send_mode.host_flags);
  if (r < 0 && net_lo_reconnect(fd)) r = sendmsg(fd, &msg, send_mode.host_flags);
  finish_socket_epipe(send_mode, r);
  return sent(true, r);
}

bool net_tcp_unconnected(int fd) { return check_tcp_unconnected(fd); }

bool necp_has_route_watch() { return g_has_necp.load(std::memory_order_acquire); }

// A network-v4 file can outlive its publisher, e.g. a standalone guest
// running against the app root. Check even when inotify is available.
void necp_route_tick() {
  if (!g_has_necp) return;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (have_clients()) refresh_route();
  else stop_unused_route_watch();
}

// Called by the epoll thread, independently of any guest call on the descriptor.
void necp_route_event() {
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (g_route_source < 0) return;  // last client already closed
  alignas(inotify_event) char buf[4096];
  ssize_t n = read(g_route_source, buf, sizeof buf);
  for (ssize_t pos = 0; pos < n;) {
    const auto* e = reinterpret_cast<const inotify_event*>(buf + pos);
    if ((e->mask & IN_Q_OVERFLOW) ||
        (e->len && (!strcmp(e->name, "network-v4") || !strcmp(e->name, "network-dns")))) {
      refresh_route();
      break;
    }
    pos += sizeof(*e) + e->len;
  }
}

bool net_ctl_fd(int fd) {
  if (!g_has_nstat.load(std::memory_order_acquire) || fd < 0) return false;
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (const auto& s : g_ctl_sockets)
    if (s.fd == fd && s.ctl_id == kNstatCtlId) return true;
  return false;
}

Sys net_ctl_write(int fd, const void* buf, size_t len) {
  if (len > 65536) return Sys::fail(d::EINVAL_);
  if (!buf && len) return Sys::fail(d::EFAULT_);
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (auto& s : g_ctl_sockets) {
    if (s.fd == fd && s.ctl_id == kNstatCtlId) {
      ntstat::handle_message(s, static_cast<const uint8_t*>(buf), len);
      return Sys::ok(len);
    }
  }
  return Sys::fail(d::EBADF_);
}

bool net_is_internal_fd(int fd) {
  if (fd < 0) return false;
  {
    std::lock_guard<std::mutex> lock(g_necp_lock);
    if (fd == g_route_source) return true;
  }
  std::lock_guard<std::mutex> lock(g_ctl_lock);
  for (const auto& s : g_ctl_sockets)
    if (s.peer == fd) return true;
  return false;
}

bool icmp_poll_err_is_readable(int fd) { return is_icmp_v4_fd(fd); }

ssize_t icmp_format_errqueue_packet(int fd, uint8_t ee_type, uint8_t ee_code, uint32_t offender_ip,
                                    uint32_t orig_dst_ip, const uint8_t* err_payload,
                                    size_t err_payload_len, bool peek, uint8_t* dst_buf,
                                    size_t dst_cap, bool* truncated_out) {
  return synthesize_icmp_err_packet(fd, ee_type, ee_code, offender_ip, orig_dst_ip, err_payload,
                                    err_payload_len, peek, dst_buf, dst_cap, truncated_out);
}

uint32_t net_guest_ifindex_to_host(uint32_t gif) { return guest_ifindex_to_host(gif); }
uint32_t net_host_ifindex_to_guest(uint32_t hif) { return host_ifindex_to_guest(hif); }

void net_fd_closed(int fd) {
  bluetooth::audio::closed(fd);
  set_inert_ctl(fd, false);
  clear_local_dgram(fd);
  ctl_close(fd);
  meta_close_unix(fd);
  wifi::on_fd_closed(fd);
  if (!g_has_necp) return;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (fd == g_route_source) {
    g_route_source = -1;
    start_route_watch();
    return;
  }
  auto* desc = necp_descriptor(fd);
  if (!desc) return;
  std::erase(desc->fds, fd);
  if (desc->fds.empty()) {
    std::erase_if(g_necp, [](const auto& d) { return d.fds.empty(); });
    stop_unused_route_watch();
    g_has_necp = !g_necp.empty();
  }
}

bool unix_fd_can_receive_rights(int fd) {
  return unix_carrier_bit(fd);
}

bool unix_fd_has_in_flight_rights(int fd) {
  if (!g_has_meta.load(std::memory_order_acquire) || fd < 0) return false;
  UnixPeerTable* tbl = g_unix_peers.load(std::memory_order_acquire);
  if (!tbl || tbl->in_flight_rights_count.load(std::memory_order_acquire) == 0) return false;
  auto m = socket_meta(fd, false);
  if (!m) return false;
  const uint32_t cidx = m->unix_conn_idx.load(std::memory_order_relaxed);
  const uint64_t cseq = m->unix_conn_seq.load(std::memory_order_acquire);
  const uint32_t bidx = m->unix_bound_idx.load(std::memory_order_relaxed);
  const uint64_t bseq = m->unix_bound_seq.load(std::memory_order_acquire);
  if (!cseq && !bseq) return false;
  shm::Hold hold(tbl->lock);
  if (cidx && cseq && cidx <= UnixPeerTable::kMaxConn && tbl->conn[cidx - 1].seq == cseq &&
      tbl->conn[cidx - 1].queued_head)
    return true;
  if (bidx && bseq && bidx <= UnixPeerTable::kMaxBound && tbl->bound[bidx - 1].seq == bseq &&
      tbl->bound[bidx - 1].queued_head)
    return true;
  return false;
}

ssize_t unix_read_discard_rights(int fd, iovec* iovs, int count) {
  int dom = 0;
  socklen_t dlen = sizeof dom;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &dom, &dlen) != 0 || dom != AF_UNIX)
    return readv(fd, iovs, count);
  return unix_recv_discard_rights(fd, iovs, count, 0);
}

void unix_peer_release_process(int32_t guest_pid) {
  if (guest_pid <= 0) return;
  auto* tbl = unix_peers();
  if (!tbl) return;
  shm::Hold hold(tbl->lock);
  uint32_t oidx = unix_find_owner_locked(*tbl, guest_pid);
  if (!oidx) return;
  auto& o = tbl->owners[oidx - 1];
  while (o.head) {
    uint32_t rn_idx = o.head;
    auto& rn = tbl->ref_nodes[rn_idx - 1];
    o.head = rn.proc_next;
    const bool is_bound = (rn.is_bound != 0);
    const uint32_t target_idx = rn.target_idx;
    const uint64_t target_seq = rn.target_seq;
    const uint32_t count = rn.refs;
    unix_remove_refnode_hash_locked(*tbl, rn_idx);
    unix_free_refnode_slot_locked(*tbl, rn_idx);
    unix_dec_target_refs_locked(*tbl, is_bound, target_idx, target_seq, count);
  }
  unix_free_owner_locked(*tbl, oidx);
}

struct UnixPeerDebugStats {
  uint32_t bound = 0;
  uint32_t pending = 0;
  uint32_t conn = 0;
  uint32_t ref_nodes = 0;
  uint32_t owners = 0;
  uint64_t in_flight_rights = 0;
};

UnixPeerDebugStats unix_peer_debug_stats() {
  UnixPeerDebugStats s{};
  auto* tbl = unix_peers();
  if (!tbl) return s;
  shm::Hold hold(tbl->lock);
  s.bound = tbl->bound_count;
  s.pending = tbl->pending_count;
  s.conn = tbl->conn_count;
  s.ref_nodes = tbl->ref_count;
  s.owners = tbl->owner_count;
  s.in_flight_rights = tbl->in_flight_rights_count.load(std::memory_order_acquire);
  return s;
}

void net_fd_export_ref(int fd, NetFdRef* out) {
  if (!out) return;
  *out = {};
  auto m = socket_meta(fd, false);
  if (!m) return;
  UnixRefToken tok{};
  if (!extract_unix_ref_token(*m, &tok)) return;
  out->dev = tok.dev;
  out->ino = tok.ino;
  out->bound_idx = tok.bound_idx;
  out->bound_seq = tok.bound_seq;
  out->conn_idx = tok.conn_idx;
  out->conn_seq = tok.conn_seq;
}

void net_fd_received(int fd, const NetFdRef* ref) {
  set_inert_ctl(fd, false);
  set_local_dgram(fd, local_dgram_probe(fd));
  const bool tcp_unconn = tcp_never_connected(fd);
  unix_peer_adopt_received(fd, /*take_new_ref=*/true, /*carrier_fd=*/-1, ref);
  if (tcp_unconn) {
    socket_meta(fd, true);
    set_tcp_unconnected(fd, true);
  }
}

void necp_duplicated(int from, int to, bool clofork, bool fileport) {
  clear_local_dgram(to);
  set_tcp_unconnected(to, is_tcp_unconnected_bit(from));
  meta_duplicate(from, to);
  if (fileport && to >= 0) {
    std::lock_guard<std::mutex> hold(g_meta_lock);
    if (std::find(g_fileport_owned_fds.begin(), g_fileport_owned_fds.end(), to) ==
        g_fileport_owned_fds.end())
      g_fileport_owned_fds.push_back(to);
  }
  if (!g_has_necp || from == to) return;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (auto* desc = necp_descriptor(from)) desc->fds.push_back({to, clofork, fileport});
}

// Darwin's FD_CLOFORK (sys/fcntl.h) has no Linux fcntl counterpart.
int necp_clofork(int fd, int flags) {
  if (!g_has_necp) return 0;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  for (auto& desc : g_necp) {
    for (auto& f : desc.fds) {
      if (f.number != fd) continue;
      if (flags >= 0) f.clofork = flags & 2;
      return f.clofork ? 2 : 0;
    }
  }
  return 0;
}

void necp_before_fork(int32_t child_pid) {
  g_necp_lock.lock();
  g_ctl_lock.lock();
  g_meta_lock.lock();
  g_conn_order.mu.lock();
  unix_peer_before_fork_locked(child_pid);
}
void necp_after_fork(bool forked, bool is_child) {
  unix_peer_finish_fork_locked(forked, is_child);
  if (g_conn_order.owner_pid != getpid()) {
    g_conn_order.active_bound_seqs.clear();
    g_conn_order.wait_seq.store(0, std::memory_order_relaxed);
    g_conn_order.owner_pid = getpid();
  }
  g_conn_order.mu.unlock();
  g_meta_lock.unlock();
  g_ctl_lock.unlock();
  g_necp_lock.unlock();
}

// XNU necp_open sets FP_CLOFORK and FP_CLOEXEC. A plain duplicate clears
// both. Apply CLOFORK before spawn file actions, CLOEXEC after them.
void necp_reset(NecpReset how) {
  if (how != NecpReset::Exec) {
    // Both Fork and Spawn children inherit any parent-thread shared_ptr reference
    // count without that thread; force-close the inherited auxiliary fd immediately.
    reset_carplay_mdns(/*force_close=*/true);
    {
      std::lock_guard<std::mutex> lock(g_meta_lock);
      for (int fp_fd : g_fileport_owned_fds) {
        if (fp_fd >= 0 && static_cast<size_t>(fp_fd) < g_fd_meta.size())
          g_fd_meta[fp_fd].reset();
        set_unix_carrier(fp_fd, false);
      }
      g_fileport_owned_fds.clear();
    }
    for (auto& w : g_local_dgram_state) w.store(0, std::memory_order_relaxed);
  } else {
    // Guest exec replaces the image in the same Linux process (SOCK_CLOEXEC never fires).
    reset_carplay_mdns(/*force_close=*/false);
    {
      std::lock_guard<std::mutex> lock(g_meta_lock);
      for (auto& slot : g_carplay_paired_ports) slot = {};
      g_carplay_paired_cursor = 0;
    }
    for (size_t w = 0; w < kInertBits / 32; ++w) {
      uint64_t word = g_local_dgram_state[w].load(std::memory_order_relaxed);
      if (!word) continue;
      for (int lane = 0; lane < 32; ++lane) {
        if (((word >> (lane * 2)) & 3ull) == kLocalDgramUnknown) continue;
        int fd = static_cast<int>(w * 32 + lane);
        int fl = fcntl(fd, F_GETFD);
        if (fl < 0 || (fl & FD_CLOEXEC)) clear_local_dgram(fd);
      }
    }
    for (size_t w = 0; w < kInertBits / 64; ++w) {
      uint64_t word = g_tcp_unconnected[w].load(std::memory_order_relaxed);
      while (word) {
        int bit = __builtin_ctzll(word);
        word &= word - 1;
        int fd = static_cast<int>(w * 64 + bit);
        int fl = fcntl(fd, F_GETFD);
        if (fl < 0 || (fl & FD_CLOEXEC)) set_tcp_unconnected(fd, false);
      }
    }
  }
  if (how == NecpReset::Exec && g_has_meta.load(std::memory_order_acquire)) {
    std::vector<std::pair<int, UnixRefToken>> closed_unix;
    {
      std::lock_guard<std::mutex> hold(g_meta_lock);
      std::vector<int> fp_sorted = g_fileport_owned_fds;
      std::sort(fp_sorted.begin(), fp_sorted.end());
      std::vector<std::pair<int, std::shared_ptr<SocketMeta>>> dropped;
      for (size_t i = 0; i < g_fd_meta.size(); ++i) {
        if (!g_fd_meta[i]) continue;
        const int fd = static_cast<int>(i);
        // fileport::owned holds private FD_CLOEXEC duplicates across in-place guest execve().
        if (std::binary_search(fp_sorted.begin(), fp_sorted.end(), fd)) continue;
        int fl = fcntl(fd, F_GETFD);
        if (fl < 0 || (fl & FD_CLOEXEC)) {
          set_unix_carrier(fd, false);
          dropped.emplace_back(fd, std::move(g_fd_meta[i]));
        }
      }
      // Deduplicate by SocketMeta* (not sockfs dev/ino) in O(N log N) so distinct SocketMeta
      // instances created by receiving the same socket multiple times via SCM_RIGHTS each
      // release 1 ref.
      std::vector<const SocketMeta*> live_ptrs;
      live_ptrs.reserve(g_fd_meta.size());
      for (const auto& cur : g_fd_meta)
        if (cur) live_ptrs.push_back(cur.get());
      std::sort(live_ptrs.begin(), live_ptrs.end());
      std::sort(dropped.begin(), dropped.end(),
                [](const auto& a, const auto& b) { return a.second.get() < b.second.get(); });
      const SocketMeta* prev = nullptr;
      for (const auto& [fd, m] : dropped) {
        if (m.get() == prev) continue;
        prev = m.get();
        if (std::binary_search(live_ptrs.begin(), live_ptrs.end(), m.get())) continue;
        UnixRefToken tok{};
        if (extract_unix_ref_token(*m, &tok)) closed_unix.emplace_back(fd, tok);
      }
    }
    if (!closed_unix.empty()) {
      const int32_t owner_pid = proc::self_pid();
      if (auto* tbl = unix_peers()) {
        shm::Hold hold(tbl->lock);
        for (const auto& [fd, tok] : closed_unix) {
          (void)fd;
          if (tok.bound_idx && tok.bound_seq)
            unix_dec_owner_ref_locked(*tbl, owner_pid, true, tok.bound_idx, tok.bound_seq);
          if (tok.conn_idx && tok.conn_seq)
            unix_dec_owner_ref_locked(*tbl, owner_pid, false, tok.conn_idx, tok.conn_seq);
        }
      }
    }
  }
  {
    std::lock_guard<std::mutex> lock(g_ctl_lock);
    if (how == NecpReset::Exec || how == NecpReset::Fork) {
      for (const auto& s : g_ctl_sockets)
        if (s.peer >= 0) close(s.peer);
      g_ctl_sockets.clear();
      g_has_nstat.store(false, std::memory_order_release);
    }
  }
  if (!g_has_necp) return;
  std::lock_guard<std::mutex> lock(g_necp_lock);
  if (g_route_source >= 0) close(g_route_source);
  g_route_source = -1;
  // Keep these numbers occupied until any surviving clients have their new
  // watch and epoll. Otherwise a just-closed fd still looks open to the child.
  std::vector<int> closing;
  for (auto& desc : g_necp) {
    std::erase_if(desc.fds, [&](const auto& f) {
      // fileport owns its private duplicate across exec and has already closed
      // it in a forked child. Only remove the child's bookkeeping here.
      if (f.fileport) return how != NecpReset::Exec;
      bool drop = how == NecpReset::Exec ? (fcntl(f.number, F_GETFD) & FD_CLOEXEC) : f.clofork;
      if (!drop) return false;
      closing.push_back(f.number);
      return true;
    });
  }
  std::erase_if(g_necp, [](const auto& d) { return d.fds.empty(); });
  g_has_necp = !g_necp.empty();
  if (how != NecpReset::Spawn && have_clients()) {
    start_route_watch();
    refresh_route();
  }
  for (int fd : closing) {
    if (trap::forget_exec_fd) trap::forget_exec_fd(fd, 0);
    close(fd);
  }
}

// A private loopback socket's name goes when its last descriptor does (in any process: a
// duplicate keeps it): net_lo_closing gives its port before a close, net_lo_closed takes the
// name away after it if nothing has it now. A name left by a process that ended is taken
// over by the next socket for the port (lo_convert).
int net_lo_closing(int fd) { return g_has_loopback ? lo_bound_port(fd) : -1; }

// After a failed send without an address (errno as the host left it): a connected private
// socket whose server went away is connected again to its port's server, if one is there now
// (true: send again). Otherwise its send is refused, as a connected UDP socket's is.
bool net_lo_reconnect(int fd) {
  int error = errno;
  if (error != ECONNREFUSED && error != ENOTCONN) return false;
  int own = g_has_loopback ? lo_bound_port(fd) : -1;
  int port = own < 0 ? 0 : g_lo_peers[own].load();
  if (!port) {
    errno = error;
    return false;
  }
  LoDir dir;
  sockaddr_un un{};
  socklen_t len = 0;
  if (lo_name(static_cast<uint32_t>(port), &un, &len, dir) && connect(fd, reinterpret_cast<sockaddr*>(&un), len) == 0)
    return true;
  errno = ECONNREFUSED;
  return false;
}

void net_lo_closed(int port) {
  LoDir dir;
  sockaddr_un un{};
  socklen_t len = 0;
  if (port < 0 || !lo_name(static_cast<uint32_t>(port), &un, &len, dir)) return;
  shm::Hold hold(lo_lock());
  if (lo_stale(un, len)) unlink(un.sun_path);
}

// Active host IPv4 DNS servers published by NetworkLink (up to 4 network-byte-order uint32_t
// entries). Empty when offline, on standalone Linux hosts, or when Android Private DNS is active.
Sys dns4(const uint64_t* a) {
  if (a[4]) return Sys::fail(d::EPERM_);
  if (!a[3]) return a[2] ? Sys::fail(d::EFAULT_) : Sys::ok();
  uint32_t addrs[4] = {};
  uint64_t bytes = static_cast<uint64_t>(read_host_dns4_list(addrs)) * sizeof(uint32_t);
  if (!a[2]) return copy_out(a[3], &bytes, sizeof bytes) ? Sys::ok() : Sys::fail(d::EFAULT_);
  uint64_t cap = 0;
  if (!copy_in(&cap, a[3], sizeof cap)) return Sys::fail(d::EFAULT_);
  uint64_t n = std::min(cap, bytes);
  if (n && !copy_out(a[2], addrs, n)) return Sys::fail(d::EFAULT_);
  if (!copy_out(a[3], &bytes, sizeof bytes)) return Sys::fail(d::EFAULT_);
  return cap < bytes ? Sys::fail(d::ENOMEM_) : Sys::ok();
}

// Parse a connected Android dnsproxyd stream after sending a getaddrinfo query.
// Presence, flags, family, type, protocol, address length, and canon_len are big-endian;
// the sockaddr payload itself is native. Drains ai_canonname and non-IPv4 records cleanly.
bool query_dnsproxyd_stream(int fd, const char* name, size_t name_len, uint8_t* stage,
                            size_t stage_cap, size_t* out_len) {
  char query[320];
  int n = snprintf(query, sizeof query, "getaddrinfo %.*s ^ 0 2 1 6 0", static_cast<int>(name_len), name) + 1;
  if (n <= 0 || static_cast<size_t>(n) > sizeof query) return false;
  auto recv_exact = [&](void* dst_buf, size_t want) -> bool {
    auto* p = static_cast<uint8_t*>(dst_buf);
    size_t got = 0;
    while (got < want) {
      ssize_t r = recv(fd, p + got, want - got, 0);
      if (r < 0 && errno == EINTR) continue;
      if (r <= 0) return false;
      got += static_cast<size_t>(r);
    }
    return true;
  };
  auto discard_exact = [&](size_t want) -> bool {
    uint8_t scratch[128];
    while (want > 0) {
      size_t chunk = std::min(want, sizeof scratch);
      if (!recv_exact(scratch, chunk)) return false;
      want -= chunk;
    }
    return true;
  };
  char status[4];
  if (send(fd, query, n, MSG_NOSIGNAL) != n || !recv_exact(status, 4) || memcmp(status, "222", 4) != 0)
    return false;
  uint32_t present = 0;
  while (recv_exact(&present, sizeof present) && present) {
    uint32_t header[5] = {};
    if (!recv_exact(header, sizeof header)) break;
    uint32_t addr_len = ntohl(header[4]);
    if (addr_len > 1024) break;
    sockaddr_storage sa{};
    size_t copy_n = std::min<size_t>(addr_len, sizeof sa);
    if (copy_n && !recv_exact(&sa, copy_n)) break;
    if (addr_len > copy_n && !discard_exact(addr_len - copy_n)) break;
    uint32_t canon_be = 0;
    if (!recv_exact(&canon_be, sizeof canon_be)) break;
    uint32_t canon_len = ntohl(canon_be);
    if (canon_len > 1024 || (canon_len && !discard_exact(canon_len))) break;
    if (addr_len >= sizeof(sockaddr_in) && sa.ss_family == AF_INET && *out_len + 4 <= stage_cap) {
      memcpy(stage + *out_len, &reinterpret_cast<const sockaddr_in*>(&sa)->sin_addr, 4);
      *out_len += 4;
    }
  }
  return true;
}

// The static NDK resolver cannot query this phone's DNS. Use Android's resolver
// socket for AF_INET / SOCK_STREAM results, with the app's default network,
// falling back to /etc/resolv.conf UDP DNS queries on standard Linux hosts.
Sys resolve4(const uint64_t* a) {
  if (!a[5] || a[5] > 254) return Sys::fail(d::EINVAL_);
  char name[256] = {};
  size_t cap = 0;
  if (!copy_in(name, a[4], a[5]) || !copy_in(&cap, a[3], sizeof cap))
    return Sys::fail(d::EFAULT_);
  for (size_t i = 0; i < a[5]; ++i)
    if (static_cast<unsigned char>(name[i]) <= ' ' || name[i] == '"' || name[i] == '\\')
      return Sys::fail(d::EINVAL_);
  size_t out_len = 0;
  if (!copy_out(a[3], &out_len, sizeof out_len)) return Sys::fail(d::EFAULT_);
  if (!cap) return Sys::ok();
  if (!vm::range_in_guest(a[2], cap)) return Sys::fail(d::EFAULT_);

  // Short-circuit IPv4 literals (with or without trailing root dot) without opening sockets.
  char trimmed[256] = {};
  size_t tlen = a[5];
  if (tlen && name[tlen - 1] == '.') --tlen;
  if (tlen > 0 && tlen < sizeof trimmed) {
    memcpy(trimmed, name, tlen);
    in_addr literal{};
    if (inet_pton(AF_INET, trimmed, &literal) == 1) {
      if (cap >= 4) {
        out_len = 4;
        if (!copy_out(a[2], &literal, 4) || !copy_out(a[3], &out_len, sizeof out_len))
          return Sys::fail(d::EFAULT_);
      }
      return Sys::ok();
    }
  }

  uint8_t stage[256] = {};
  const size_t stage_cap = std::min<size_t>(cap, sizeof stage);
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return Sys::fail(d::err(errno));
  timeval tv{5, 0};
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  sockaddr_un server{AF_UNIX, "/dev/socket/dnsproxyd"};
  bool used_android_dns = false;
  {
    // DNS resolution can block for seconds on dnsproxyd or UDP nameservers;
    // release constrained workqueue concurrency while waiting on the host.
    threads::BlockingGuard bg;
    if (connect(fd, reinterpret_cast<sockaddr*>(&server), sizeof server) == 0) {
      used_android_dns = true;
      query_dnsproxyd_stream(fd, name, a[5], stage, stage_cap, &out_len);
    }
    close(fd);
    // Only an unreachable resolver socket falls back: a connected dnsproxyd that
    // answers nothing (a negative answer, or strict Private DNS refusing plain
    // queries) is Android's answer to respect, not a cue to retry over UDP.
    if (!used_android_dns) {
      resolve4_linux_dns(name, a[5], stage, stage_cap, &out_len);
    }
  }
  if (out_len && !copy_out(a[2], stage, out_len)) return Sys::fail(d::EFAULT_);
  if (!copy_out(a[3], &out_len, sizeof out_len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

bool net_call(int n, const uint64_t* a, Sys* out) {
  if (n >= B___nexus_open && n <= B___channel_set_opt)
    return bluetooth::audio::call(g_exe_path, n, a, out);
  int fd = a[0];
  // Check before address conversion and before the special mDNS path.
  if ((n == B_bind || n == B_listen || n == B_connect || n == B_connect_nocancel || n == B_connectx ||
       n == B_sendto || n == B_sendto_nocancel || n == B_sendmsg || n == B_sendmsg_nocancel || n == B_sendmsg_x) &&
      stale_carplay_socket(fd)) {
    *out = Sys::fail(d::err(ENETUNREACH));
    return true;
  }
  switch (n) {
    case B_socket: *out = open_socket(a[0], a[1], a[2]); return true;
    case B_socketpair: {
      if (!vm::range_in_guest(a[3], sizeof(int[2]))) { *out = Sys::fail(d::EFAULT_); return true; }
      int pair[2];
      int domain = a[0] == 1 ? AF_UNIX : int(a[0]);
      *out = host(socketpair(domain, a[1], a[2], pair));
      if (!out->err) {
        if (!copy_out(a[3], pair, sizeof pair)) {
          close(pair[0]);
          close(pair[1]);
          *out = Sys::fail(d::EFAULT_);
          return true;
        }
        int stype = static_cast<int>(a[1]) & 0xf;
        bool is_udgram = domain == AF_UNIX && stype == SOCK_DGRAM;
        set_inert_ctl(pair[0], false);
        set_inert_ctl(pair[1], false);
        set_local_dgram(pair[0], is_udgram);
        set_local_dgram(pair[1], is_udgram);
        meta_install_fresh(pair[0], false);
        meta_install_fresh(pair[1], false);
        if (domain == AF_UNIX) {
          set_unix_carrier(pair[0], true);
          set_unix_carrier(pair[1], true);
          unix_peer_note_socketpair(pair[0], pair[1], stype);
        }
      }
      return true;
    }
    case B_connectx: {
      // Argument failures before dst.read leave the socket as it was: still waiting (kevent.h).
      struct Endpoints {
        uint32_t srcif;
        uint64_t src;
        uint32_t src_len;
        uint64_t dst;
        uint32_t dst_len;
      };
      Endpoints ep{};
      if (!copy_in(&ep, a[1], sizeof ep)) { *out = Sys::fail(d::EFAULT_); return true; }
      if (a[6] && !vm::range_in_guest(a[6], sizeof(size_t))) { *out = Sys::fail(d::EFAULT_); return true; }
      if (a[7] && !vm::range_in_guest(a[7], sizeof(uint32_t))) { *out = Sys::fail(d::EFAULT_); return true; }
      if ((ep.srcif && ep.srcif != kInterfaceIndex) || a[5]) { *out = Sys::fail(d::ENOTSUP_); return true; }
      Address dst, src;
      int e = dst.read(ep.dst, ep.dst_len);
      if (!e && dst.storage.ss_family == AF_INET && is_multipath_fd(fd)) map_ipv4(dst);
      // WebKit retries QUIC path migration indefinitely without NECP flow
      // registrations. Let its TCP candidate win before it starts migrating.
      if (!e && dst.storage.ss_family == AF_INET &&
          reinterpret_cast<sockaddr_in*>(dst.ptr())->sin_port == htons(443) &&
          std::string_view(g_exe_path).ends_with("/com.apple.WebKit.Networking")) {
        int type;
        socklen_t length = sizeof type;
        if (!getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) && type == SOCK_DGRAM)
          e = d::err(ENETUNREACH);
      }
      if (!e && ep.src) {
        e = src.read(ep.src, ep.src_len, true);
        if (!e && src.storage.ss_family == AF_INET && is_multipath_fd(fd)) map_ipv4(src);
        bool done = false;
        if (!e) e = lo_route(fd, src, true, &done);
        if (!e && !done) {
          if (bind(fd, src.ptr(), src.len) < 0) e = d::err(errno);
          else if (src.storage.ss_family == AF_UNIX && !lo_routed(src)) unix_peer_note_bind(fd, src);
        }
      }
      bool done;
      if (!e) e = lo_route(fd, dst, false, &done);
      *out = e ? Sys::fail(e) : lo_connected(fd, dst, connect_socket(fd, dst));
      if (!out->err || out->err == d::EINPROGRESS_) {
        size_t sent = 0;
        uint32_t cid = 1;
        if ((a[6] && !copy_out(a[6], &sent, sizeof sent)) ||
            (a[7] && !copy_out(a[7], &cid, sizeof cid)))
          *out = Sys::fail(d::EFAULT_);
      }
      return true;
    }
    case B_bind: case B_connect: case B_connect_nocancel: {
      Address addr;
      int e = addr.read(a[1], a[2], n == B_bind);
      uint8_t fam = 0;
      const bool have_fam =
          e == d::EAFNOSUPPORT_ && n != B_bind && a[2] >= 2 && copy_in(&fam, a[1] + 1, 1);
      if (have_fam && fam == 32) {
        if (a[2] >= 8) {
          uint32_t ctl_id = 0;
          if (!copy_in(&ctl_id, a[1] + 4, 4)) { *out = Sys::fail(d::EFAULT_); return true; }
          ctl_connect(fd, ctl_id);
        }
        kevent::socket_connecting(fd);
        *out = Sys::ok();  // PF_SYSTEM control socket
      } else if (have_fam && fam == AF_UNSPEC && local_dgram(fd) && !is_pf_system_fd(fd) &&
                 !net_route_fd(fd) && lo_bound_port(fd) < 0) {
        unix_peer_disconnect_dgram_host(fd);
        *out = a[2] <= 2 ? Sys::fail(d::EINVAL_) : Sys::fail(d::ENOENT_);
      } else if (e) {
        // XNU unp_connect disconnects an existing SOCK_DGRAM peer before name/family
        // checks, but rejects addrlen < 2 (EINVAL) before disconnecting.
        if (n != B_bind && a[2] >= 2 && e != d::EFAULT_ && local_dgram(fd) &&
            !is_pf_system_fd(fd) && !net_route_fd(fd) && lo_bound_port(fd) < 0) {
          unix_peer_disconnect_dgram_host(fd);
        }
        *out = Sys::fail(e);
      } else {
        bool done = false;
        if ((e = lo_route(fd, addr, n == B_bind, &done))) *out = Sys::fail(e);
        else if (done) *out = Sys::ok();
        else if (n == B_bind) *out = bind_guest(fd, addr);
        else *out = lo_connected(fd, addr, connect_socket(fd, addr));
      }
      return true;
    }
    case B_getsockname: case B_getpeername: case B_recvfrom: case B_recvfrom_nocancel: {
      bool recv = n == B_recvfrom || n == B_recvfrom_nocancel;
      uint64_t dst = a[recv ? 4 : 1], len = a[recv ? 5 : 2];
      if (!recv || dst) {
        uint32_t cap = 0;
        if (!copy_in(&cap, len, sizeof cap) || !vm::range_in_guest(dst, std::min(cap, kAddressMax))) {
          *out = Sys::fail(d::EFAULT_);
          return true;
        }
      }
      Address addr;
      ssize_t r;
      if (recv) {
        if (a[2] && !vm::range_in_guest(a[1], a[2])) {
          if (!is_icmp_v4_fd(fd)) {
            bool nonblock = (message_flags(a[3]) & MSG_DONTWAIT) != 0;
            if (!nonblock) {
              int fl = fcntl(fd, F_GETFL);
              nonblock = fl >= 0 && (fl & O_NONBLOCK) != 0;
            }
            if (nonblock) {
              char probe;
              ssize_t pr = recvfrom(fd, &probe, 1, MSG_PEEK | MSG_DONTWAIT, nullptr, nullptr);
              if (pr < 0) {
                *out = host(pr);
                return true;
              }
            }
          }
          *out = Sys::fail(d::EFAULT_);
          return true;
        }
        if (is_icmp_v4_fd(fd)) {
          if (a[2] > 65536) { *out = Sys::fail(d::EINVAL_); return true; }
          std::vector<uint8_t> flat(a[2]);
          sockaddr_storage icmp_peer{};
          socklen_t icmp_peer_len = 0;
          const int rflags = message_flags(a[3]);
          {
            threads::BlockingGuard bg(!(rflags & MSG_DONTWAIT) && threads::fd_may_block(fd));
            r = icmp_recv_packet(fd, flat.empty() ? nullptr : flat.data(), flat.size(), rflags,
                                 dst ? &icmp_peer : nullptr, dst ? &icmp_peer_len : nullptr);
          }
          if (r > 0 && !copy_out(a[1], flat.data(), static_cast<size_t>(r))) {
            *out = Sys::fail(d::EFAULT_);
            return true;
          }
          if (r >= 0 && dst && icmp_peer_len > 0) {
            memcpy(&addr.storage, &icmp_peer, icmp_peer_len);
            addr.len = icmp_peer_len;
          }
        } else {
          const bool icmp6_rx = is_icmp_v6_fd(fd);
          const int rflags = message_flags(a[3]);
          const bool discard_rights = !icmp6_rx && unix_fd_can_receive_rights(fd);
          auto receive = [&]() -> ssize_t {
            if (discard_rights) {
              iovec iov{reinterpret_cast<void*>(a[1]), a[2]};
              return unix_recv_discard_rights(fd, &iov, 1, rflags,
                                              dst ? addr.ptr() : nullptr,
                                              dst ? &addr.len : nullptr);
            }
            return recvfrom(fd, reinterpret_cast<void*>(a[1]), a[2], rflags,
                            (dst || icmp6_rx) ? addr.ptr() : nullptr,
                            (dst || icmp6_rx) ? &addr.len : nullptr);
          };
          {
            threads::BlockingGuard bg(!(rflags & MSG_DONTWAIT) && threads::fd_may_block(fd));
            r = receive();
            if (r < 0 && errno == EFAULT && memobj::prepare_write(a[1], a[2])) r = receive();
          }
          if (r >= 8 && a[2] >= 8 && icmp6_rx) {
            uint8_t hdr8[8];
            if (copy_in(hdr8, a[1], 8)) {
              icmp6_fixup_reply_header(fd, hdr8, addr.len ? addr.ptr() : nullptr, addr.len, rflags);
              (void)copy_out(a[1], hdr8, 8);
            }
          }
        }
      } else {
        r = n == B_getpeername ? getpeername(fd, addr.ptr(), &addr.len)
                              : getsockname(fd, addr.ptr(), &addr.len);
        if (r >= 0 && n == B_getpeername) {
          set_tcp_unconnected(fd, false);
          const bool inet = addr.storage.ss_family == AF_INET || addr.storage.ss_family == AF_INET6;
          if (auto m = socket_meta(fd, inet))
            m->connect_attempted.store(true, std::memory_order_release);
          tcp_endpoints::connected(fd);
        }
        if (r >= 0 && is_multipath_fd(fd)) unmap_ipv4(addr);
      }
      if (r >= 0 && dst && !addr.write_guest(dst, len)) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      *out = host(r);
      return true;
    }
    case B_sendto: case B_sendto_nocancel: {
      if (net_ctl_fd(fd)) {
        if (a[2] > 65536) { *out = Sys::fail(d::EINVAL_); return true; }
        std::vector<uint8_t> flat(a[2]);
        if (a[2] && !copy_in(flat.data(), a[1], a[2])) { *out = Sys::fail(d::EFAULT_); return true; }
        *out = net_ctl_write(fd, flat.data(), flat.size());
        return true;
      }
      if (torch::is_inherited_writable(fd)) {
        *out = Sys::fail(d::EPERM_);
        return true;
      }
      Address addr;
      int e = a[4] ? addr.read(a[4], a[5]) : 0;
      bool done;
      if (!e && a[4]) {
        e = lo_route(fd, addr, false, &done);
      }
      if (!e && is_icmp_v4_fd(fd)) {
        if (a[2] > 65536) { *out = Sys::fail(d::EINVAL_); return true; }
        std::vector<uint8_t> flat(a[2]);
        if (a[2] && !copy_in(flat.data(), a[1], a[2])) { *out = Sys::fail(d::EFAULT_); return true; }
        int sflags = MSG_NOSIGNAL | message_flags(a[3]);
        ssize_t sr;
        {
          threads::BlockingGuard bg(!(sflags & MSG_DONTWAIT) && threads::fd_may_block(fd));
          sr = icmp_send_packet(fd, flat.data(), flat.size(), sflags,
                                a[4] ? addr.ptr() : nullptr, a[4] ? addr.len : 0);
        }
        *out = host(sr);
        return true;
      }
      if (!e && a[2] && !vm::range_in_guest(a[1], a[2])) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      if (!e && is_icmp_v6_fd(fd) && a[2] >= 8) {
        uint8_t hdr8[8];
        if (copy_in(hdr8, a[1], sizeof hdr8)) {
          icmp6_note_send(fd, hdr8, sizeof hdr8,
                          a[4] ? addr.ptr() : nullptr, a[4] ? addr.len : 0);
        }
      }
      bool dgram = !e && local_dgram(fd);
      std::vector<uint8_t> control;
      const SocketSendMode send_mode =
          e ? SocketSendMode{} : prepare_socket_send(fd, message_flags(a[3]), dgram);
      if (!e && a[4] && !dgram) {
        iovec vec{reinterpret_cast<void*>(a[1]), a[2]};
        ssize_t mdns_r = -1;
        int mdns_e = 0;
        auto mdns_out = try_send_carplay_mdns(fd, addr, control, &vec, 1, send_mode.host_flags,
                                              &mdns_r, &mdns_e);
        if (mdns_out == CarPlayMdnsOutcome::kHandledSend) {
          finish_socket_epipe(send_mode, mdns_r);
          *out = send_result(fd, addr, true, false, mdns_r, a[2]);
          return true;
        }
        if (mdns_out == CarPlayMdnsOutcome::kFallbackReady) {
          e = mdns_e;
        } else {
          e = route_carplay(fd, addr, &control);
        }
      }
      auto send = [&] {
        if (!control.empty()) {
          iovec vec{reinterpret_cast<void*>(a[1]), a[2]};
          msghdr msg{};
          msg.msg_name = addr.ptr();
          msg.msg_namelen = addr.len;
          msg.msg_iov = &vec;
          msg.msg_iovlen = 1;
          msg.msg_control = control.data();
          msg.msg_controllen = control.size();
          return sendmsg(fd, &msg, send_mode.host_flags);
        }
        return sendto(fd, reinterpret_cast<void*>(a[1]), a[2], send_mode.host_flags,
                      a[4] ? addr.ptr() : nullptr, a[4] ? addr.len : 0);
      };
      long r = -1;
      if (!e) {
        {
          threads::BlockingGuard bg(send_mode.may_block);
          r = send();
          if (r < 0 && !a[4] && net_lo_reconnect(fd)) r = send();
        }
        finish_socket_epipe(send_mode, r);
      }
      *out = e ? Sys::fail(e) : send_result(fd, addr, a[4] != 0, dgram, r, a[2]);
      return true;
    }
    case B_sendmsg: case B_sendmsg_nocancel: case B_recvmsg: case B_recvmsg_nocancel: {
      const bool recv = n == B_recvmsg || n == B_recvmsg_nocancel;
      if (!recv && torch::is_inherited_writable(fd)) {
        *out = Sys::fail(d::EPERM_);
        return true;
      }
      *out = socket_message(fd, a[1], message_flags(a[2]), recv);
      return true;
    }
    case B_recvmsg_x: case B_sendmsg_x: {
      // Batches of datagrams (Network.framework's UDP: QUIC, DNS). struct msghdr_x is
      // Darwin's msghdr and then size_t msg_datalen: one message at a time through
      // socket_message, the ones after the first without waiting, as XNU does.
      constexpr uint64_t kSize = 56;
      const bool receive = n == B_recvmsg_x;
      if (!receive && torch::is_inherited_writable(fd)) {
        *out = Sys::fail(d::EPERM_);
        return true;
      }
      uint64_t count = std::min<uint64_t>(a[2], 256);
      if (!count || !vm::range_in_guest(a[1], count * kSize)) {
        *out = Sys::fail(count ? d::EFAULT_ : d::EINVAL_);
        return true;
      }
      int flags = message_flags(a[3]);
      uint64_t done = 0;
      for (; done < count; ++done) {
        uint64_t m = a[1] + done * kSize;
        Sys r = socket_message(fd, m, done ? (flags | MSG_DONTWAIT) : flags, receive);
        if (r.err) {
          if (!done) *out = r;
          break;
        }
        if (!copy_out(m + 48, &r.v0, sizeof r.v0)) {
          if (!done) *out = Sys::fail(d::EFAULT_);
          break;
        }
      }
      if (done) *out = Sys::ok(done);
      return true;
    }
    case B_listen:
      *out = listen_socket(fd, static_cast<int>(a[1]));
      if (!out->err) {
        if (tcp_never_connected(fd)) set_tcp_unconnected(fd, true);
        kevent::socket_ready(fd);
      }
      return true;
    case B_accept: case B_accept_nocancel: {
      threads::BlockingGuard bg(threads::fd_may_block(fd));
      *out = accept_socket(fd, a[1], a[2]);
      return true;
    }
    case B_shutdown: {
      *out = host(shutdown(fd, a[1]));
      if (!out->err && (a[1] == SHUT_WR || a[1] == SHUT_RDWR)) {
        if (auto m = socket_meta(fd, true)) m->self_shutdown_wr.store(true, std::memory_order_release);
        if (a[1] == SHUT_RDWR) unix_peer_note_shutdown_rdwr(fd);
      }
      return true;
    }
    case B_getsockopt: case B_setsockopt:
      *out = socket_option(fd, a, n == B_getsockopt);
      return true;
    case B_necp_open: *out = necp_open(); return true;
    case B_necp_client_action: *out = necp_action(a); return true;
    default: return false;
  }
}
}  // namespace idroid::trap

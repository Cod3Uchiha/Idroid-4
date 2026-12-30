// SPDX-License-Identifier: GPL-3.0-or-later

// Synthetic route records; exercise the real production NET_RT_DUMP serializer.
#include <arpa/inet.h>
#include <initializer_list>
#include <cstdio>
#include <cstring>
#include <sys/socket.h>
#include "../../kernel/network_route.h"
#include "../../kernel/wifi.h"
#include "../../kernel/proc.h"
#include "../../kernel/trap.h"
namespace idroid::wifi {
CarPlayLink active;
CarPlayLink carplay_link() { return active; }
bool enabled() { return false; }
bool powered() { return false; }
bool associated() { return false; }
bool control_plane() { return false; }
}
namespace idroid::proc { int32_t self_pid() { return 1; } Transfers& transfers() { static Transfers value{}; return value; } }
namespace idroid::path { const char* root() { return "/"; } size_t root_len() { return 1; } }
namespace idroid::trap {
static NetworkRoute fixture;
NetworkRoute network_route() { return fixture; }
uint32_t net_guest_ifindex_to_host(uint32_t) { return 0; }
uint32_t net_host_ifindex_to_guest(uint32_t) { return 0; }
bool net_loopback(const sockaddr_storage&) { return false; }
bool copy_in(void* dst, uint64_t src, size_t n) { memcpy(dst, reinterpret_cast<void*>(src), n); return true; }
bool copy_out(uint64_t dst, const void* src, size_t n) { memcpy(reinterpret_cast<void*>(dst), src, n); return true; }
Sys net_mib(const int*, unsigned, uint64_t, uint64_t);
}
int main() {
  using namespace idroid::trap;
  fixture.addr = 1; fixture.mask = 0xffffff; fixture.published = true; fixture.flags = 0x0864;
  const int name[] = {4,17,0,2,1,0};
  unsigned char bytes[512] = {};
  auto dump = [&] {
    uint64_t size = sizeof bytes;
    auto result = net_mib(name, 6, reinterpret_cast<uint64_t>(bytes), reinterpret_cast<uint64_t>(&size));
    return result.err ? UINT64_MAX : size;
  };
  if (!fixture.routed() || dump() != 0) {
    fprintf(stderr, "NET_RT_DUMP published nondefault omitted: FAILED\n"); return 1;
  }
  fixture.flags |= 1;
  if (!fixture.routed() || dump() != 144 || bytes[2] != 5 || bytes[3] != 4) return 2;
  fixture.addr = 0;
  if (fixture.routed() || dump() != 0) return 3;
  // CarPlay is an extra local address for the sender. Both copies of
  // getifaddrs see it, but NET_RT_DUMP and the default address stay intact.
  using idroid::wifi::active;
  active = {htonl(0xc0a80132), htonl(0xffffff00), htonl(0xc0a80116), 1};
  if (dump() != 0) return 4;
  fixture.addr = htonl(0x0a000002);
  if (dump() != 144) return 5;
  uint32_t addr, mask;
  if (!net_en0_ipv4(&addr, &mask) || addr != fixture.addr || mask != fixture.mask) return 6;
  for (int op : {3, 6}) {
    int list[] = {4, 17, 0, 2, op, 4};
    size_t first = (op == 3 ? 112 : 160) + 24;
    auto addresses = [&] {
      uint64_t size = sizeof bytes;
      auto r = net_mib(list, 6, reinterpret_cast<uint64_t>(bytes), reinterpret_cast<uint64_t>(&size));
      return r.err ? UINT64_MAX : size;
    };
    if (addresses() != first + 2 * 68 || memcmp(bytes + first + 40, &active.local, 4) ||
        memcmp(bytes + first + 24, &active.mask, 4) || memcmp(bytes + first + 108, &fixture.addr, 4)) return 7;
    uint32_t old = fixture.addr;
    fixture.addr = active.local;
    if (addresses() != first + 68) return 8;
    fixture.addr = old;
    active.mdns_responder = true;
    if (addresses() != first + 68 || memcmp(bytes + first + 40, &active.local, 4)) return 9;
    active.mdns_responder = false;
  }
  active = {};
  // Published direct cellular/VPN default route (gateway == 0, flags bit 0 set):
  // NET_RT_DUMP emits an AF_LINK default route while NET_RT_FLAGS(RTF_GATEWAY) omits it.
  fixture.addr = htonl(0x0a141e28);
  fixture.mask = htonl(0xffffffffu);
  fixture.gateway = 0;
  fixture.flags = 0x076d;
  fixture.published = true;
  if (dump() != 144 || bytes[92 + 16 + 1] != 18 /* AF_LINK */) return 10;
  const int gw_flags[] = {4, 17, 0, 2, 2 /* NET_RT_FLAGS */, 2 /* RTF_GATEWAY */};
  uint64_t gw_size = sizeof bytes;
  if (net_mib(gw_flags, 6, reinterpret_cast<uint64_t>(bytes), reinterpret_cast<uint64_t>(&gw_size)).err || gw_size != 0)
    return 11;
  // Unpublished live route fallback (e.g. stacked 464XLAT CLAT when Android hides
  // RTM_GETROUTE): a source address present in getifaddrs() still emits a direct default
  // route in NET_RT_DUMP even when RTM_GETROUTE cannot resolve 192.0.2.1 from that source.
  fixture = {};
  fixture.addr = htonl(0x7f000001u);
  fixture.published = false;
  if (dump() != 144 || bytes[92 + 16 + 1] != 18 /* AF_LINK */) return 12;
  // An unpublished address not present on any host interface must still be dropped.
  fixture.addr = htonl(0xc6336401u);  // 198.51.100.1 (TEST-NET-2)
  if (dump() != 0) return 13;
  puts("route interface replay: default and scoped addresses ok");
}

// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of VideoToolbox bridge helpers (kernel/avc.h): reply admission bitmask
// validation, device node codec lookup, macOS client allowlist, service classification,
// and target table invariants.
//   scripts/test-host.sh
#include <sys/socket.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <thread>

#include "../../kernel/avc.h"

using namespace idroid::avc;

namespace {

int g_failures = 0;

void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++g_failures;
  } else {
    printf("ok %s\n", what);
  }
}

void test_admitted() {
  check(admitted(0x80 | kAvc, kAvc), "admits AVC reply");
  check(admitted(0x80 | kHevc, kHevc), "admits HEVC reply");
  check(admitted(0x80 | kVp9, kVp9), "admits VP9 reply");
  check(admitted(0x80 | kAv1, kAv1), "admits AV1 reply");
  check(admitted(0x80 | kAvc | kHevc | kAerial | kSurfaces, kAvc),
        "admits reply with additional supported codecs, aerial, and surfaces");

  // Reject old unqualified ack (1) and replies missing 0x80 marker.
  check(!admitted(1, kAvc), "rejects legacy unqualified ack (1)");
  check(!admitted(kAvc, kAvc), "rejects reply without 0x80 flag");
  check(!admitted(0x80, kAvc), "rejects reply missing requested codec bit");
  check(!admitted(0x80 | kAvc, kHevc), "rejects reply with wrong codec bit");

  // Bit 5 (0x20) is the unfenced surface protocol and must be rejected.
  check(!admitted(0x80 | kAvc | 0x20, kAvc), "rejects unfenced surface bit (0x20)");

  // Non-video bits are not valid standalone codec requests.
  check(!admitted(0x80 | kAerial, kAerial), "rejects non-video codec kAerial");
  check(!admitted(0x80 | kSurfaces, kSurfaces), "rejects non-video codec kSurfaces");
  check(!admitted(0x80 | kVideo, 0), "rejects zero codec mask");
}

void test_device_codec() {
  check(device_codec("/dev/idroid-avc") == kAvc, "maps /dev/idroid-avc -> kAvc");
  check(device_codec("/dev/idroid-hevc") == kHevc, "maps /dev/idroid-hevc -> kHevc");
  check(device_codec("/dev/idroid-vp9") == kVp9, "maps /dev/idroid-vp9 -> kVp9");
  check(device_codec("/dev/idroid-av1") == kAv1, "maps /dev/idroid-av1 -> kAv1");
  check(device_codec("/dev/idroid-avc2") == 0, "rejects unknown device suffix");
  check(device_codec("/dev/null") == 0, "rejects unrelated device");
}

void test_mac_codecs_and_is_service() {
  check(mac_codecs(nullptr) == 0, "mac_codecs(nullptr) == 0");
  check(mac_codecs(kMacAerial) == kHevc, "WallpaperAerialsExtension gets HEVC only");
  check(mac_codecs("/System/Volumes/Preboot/Cryptexes/OS/System/Library/Frameworks/"
                   "WebKit.framework/Versions/A/XPCServices/com.apple.WebKit.GPU.xpc/"
                   "Contents/MacOS/com.apple.WebKit.GPU") == kVideo,
        "WebKit.GPU gets full video set");
  check(mac_codecs("/System/Applications/QuickTime Player.app/Contents/MacOS/QuickTime Player") == kVideo,
        "QuickTime Player gets full video set");
  check(mac_codecs("/System/Applications/Photos.app/Contents/MacOS/Photos") == kVideo,
        "Photos gets full video set");
  check(mac_codecs("/System/Library/Frameworks/QuickLookUI.framework/Versions/A/XPCServices/"
                   "QuickLookUIService.xpc/Contents/MacOS/QuickLookUIService") == kVideo,
        "QuickLookUIService gets full video set");
  check(mac_codecs("/usr/bin/true") == 0, "unrelated binary gets 0");

  check(is_service(kService), "videocodecd is a service");
  check(is_service(kMacAerial), "WallpaperAerialsExtension is a service");
  check(is_service("/System/Applications/Photos.app/Contents/MacOS/Photos"), "Photos is a service");
  check(!is_service(nullptr), "nullptr is not a service");
  check(!is_service("/System/Applications/Finder.app/Contents/MacOS/Finder"), "Finder is not a service");
}

void test_targets() {
  check(sizeof(kTargets) / sizeof(kTargets[0]) == 3, "three built-in targets (iOS, tvOS and macOS)");
  check(!kTargets[0].mac && !kTargets[1].mac && kTargets[2].mac,
        "targets 0 and 1 are iOS/tvOS, target 2 is macOS");
  check(!kTargets[0].surfaces && kTargets[1].surfaces && kTargets[2].surfaces,
        "tvOS and macOS targets enable direct surface writes");
  check(kTargets[0].cache_fingerprint != kTargets[1].cache_fingerprint &&
            kTargets[0].cache_fingerprint != kTargets[2].cache_fingerprint &&
            kTargets[1].cache_fingerprint != kTargets[2].cache_fingerprint,
        "target fingerprints are distinct");
  check(kTargets[0].factory != 0 && kTargets[0].hevc_factory != 0 && kTargets[0].create_session == 0,
        "iOS target provides built-in factories and no macOS hook");
  check(kTargets[1].factory != 0 && kTargets[1].hevc_factory != 0 && kTargets[1].create_session == 0,
        "tvOS target provides built-in factories and no macOS hook");
  check(kTargets[2].factory == 0 && kTargets[2].hevc_factory == 0 && kTargets[2].create_session != 0,
        "macOS target provides create_session hook");
}

void test_header_and_status() {
  check(header_magic(kAvc, false, false, true) == 0x49415631u, "AVC never sets full-range flag");
  check(header_magic(kVp9, false, true, true) == (0x49565039u | 0x80000000u), "VP9 never sets full-range flag");
  check(header_magic(kAv1, false, true, true) == (0x49414f31u | 0x80000000u), "AV1 never sets full-range flag");
  check(header_magic(kHevc, true, true, true) == (0x49485632u | 0x80000000u), "Aerial never sets full-range flag");
  check(header_magic(kHevc, false, true, false) == (0x49485631u | 0x80000000u),
        "legacy HEVC omits full-range flag");
  check(header_magic(kHevc, false, true, true) == (0x49485631u | 0x80000000u | kFullRangeFlag),
        "probed HEVC sets full-range flag");

  check(valid_status(kAvc, false, 0) && !valid_status(kAvc, false, 1) && !valid_status(kAvc, false, 10),
        "AVC accepts status 0 only");
  check(valid_status(kHevc, false, 0) && valid_status(kHevc, false, 10) &&
            !valid_status(kHevc, false, 1) && !valid_status(kHevc, false, 11),
        "legacy HEVC rejects full-range status 1 and 11");
  check(valid_status(kHevc, true, 0) && valid_status(kHevc, true, 1) &&
            valid_status(kHevc, true, 10) && valid_status(kHevc, true, 11),
        "probed HEVC accepts status 0, 1, 10, 11");
  check(valid_status(kVp9, false, 10) && !valid_status(kVp9, true, 11), "VP9 rejects status 11");

  check(pixel_format_for_status(0) == k420v && pixel_format_for_status(1) == k420f &&
            pixel_format_for_status(10) == kX420 && pixel_format_for_status(11) == kXf20,
        "status maps to expected CoreVideo FourCC");
}

void test_full_range_probe_negotiation() {
  auto write_be = [](int fd, uint32_t v) {
    uint32_t be = __builtin_bswap32(v);
    return write(fd, &be, 4) == 4;
  };
  auto read_be = [](int fd, uint32_t& out) {
    uint32_t be = 0;
    size_t got = 0;
    auto* p = reinterpret_cast<uint8_t*>(&be);
    while (got < 4) {
      ssize_t n = read(fd, p + got, 4 - got);
      if (n <= 0) return false;
      got += static_cast<size_t>(n);
    }
    out = __builtin_bswap32(be);
    return true;
  };
  // 1. Mock new listener: acknowledges IHF0 with byte 1, receives extended HEVC magic, replies 11 -> xf20.
  {
    int sv[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair for new listener");
    uint32_t seen_probe = 0, seen_magic = 0;
    std::thread server([&] {
      uint8_t ack = 1;
      if (read_be(sv[1], seen_probe) && seen_probe == kFullRangeProbe && write(sv[1], &ack, 1) == 1 &&
          read_be(sv[1], seen_magic)) {
        write_be(sv[1], 11);
      }
      close(sv[1]);
    });
    uint8_t ack = 0;
    bool full = write_be(sv[0], kFullRangeProbe) && read(sv[0], &ack, 1) == 1 && ack == 1;
    uint32_t magic = header_magic(kHevc, false, true, full);
    uint32_t status = 99;
    check(full && write_be(sv[0], magic) && read_be(sv[0], status), "new listener negotiates full range");
    close(sv[0]);
    server.join();
    check(seen_probe == kFullRangeProbe && seen_magic == (0x49485631u | 0x80000000u | kFullRangeFlag),
          "new listener saw probe and extended HEVC header");
    check(valid_status(kHevc, full, status) && pixel_format_for_status(status) == kXf20,
          "new listener status 11 resolves to xf20");
  }
  // 2. Mock old listener: closes on IHF0; client reconnects on legacy IHV1 without 0x00800000.
  {
    int sv1[2], sv2[2];
    check(socketpair(AF_UNIX, SOCK_STREAM, 0, sv1) == 0 && socketpair(AF_UNIX, SOCK_STREAM, 0, sv2) == 0,
          "socketpairs for old listener");
    uint32_t seen_legacy = 0;
    std::thread server([&] {
      uint32_t first = 0;
      if (read_be(sv1[1], first) && first == kFullRangeProbe) close(sv1[1]);
      if (read_be(sv2[1], seen_legacy)) write_be(sv2[1], 10);
      close(sv2[1]);
    });
    uint8_t ack = 0;
    bool full = write_be(sv1[0], kFullRangeProbe) && read(sv1[0], &ack, 1) == 1 && ack == 1;
    close(sv1[0]);
    uint32_t magic = header_magic(kHevc, false, true, full);
    uint32_t status = 99;
    check(!full && write_be(sv2[0], magic) && read_be(sv2[0], status), "old listener falls back to legacy IHV1");
    close(sv2[0]);
    server.join();
    check(seen_legacy == (0x49485631u | 0x80000000u), "old listener never receives 0x00800000");
    check(valid_status(kHevc, full, status) && pixel_format_for_status(status) == kX420,
          "old listener status 10 resolves to x420");
    check(!valid_status(kHevc, full, 11), "old listener rejects status 11");
  }
}

}  // namespace

int main() {
  test_admitted();
  test_device_codec();
  test_mac_codecs_and_is_service();
  test_targets();
  test_header_and_status();
  test_full_range_probe_negotiation();
  if (g_failures) {
    fprintf(stderr, "%d failure(s)\n", g_failures);
    return 1;
  }
  puts("all avc tests passed");
  return 0;
}

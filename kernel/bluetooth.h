// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <fcntl.h>
#include <unistd.h>

#include <atomic>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace idroid::bluetooth {

// Set once before launchd, only for a boot with the optional Bluetooth link.
inline const char* socket_path = nullptr;
inline std::atomic<bool> wireless_iap{false};
inline bool daemon(const char* path) { return !strcmp(path, "/usr/sbin/bluetoothd"); }
bool supported(const char* machine, const char* build, const char* socket);

// The Android device's own address, once the app has learned it: six bytes beside the socket,
// in reading order. An Apple headset signs the address of the phone it is connected to, and iOS
// compares that with its own, which it has from the device tree and not from its controller.
inline bool host_address(uint8_t (&address)[6]) {
  const char* name = socket_path ? strrchr(socket_path, '/') : nullptr;
  if (!name) return false;
  char path[160];
  const int n = snprintf(path, sizeof path, "%.*s/bluetooth-address", int(name - socket_path), socket_path);
  if (n < 0 || size_t(n) >= sizeof path) return false;
  const int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  uint8_t bytes[7];
  const bool complete = read(fd, bytes, sizeof bytes) == 6;
  close(fd);
  if (complete) memcpy(address, bytes, 6);
  return complete;
}

// bluetoothd's VIRT transport on 24B156 opens two paths derived from this
// prefix. See the transport observations in tiann/iDroid#1684.
inline constexpr char kTransport[] = "BT_HCI_TRANSPORT=VIRT:VIRT:/dev/idroid-hci";
inline constexpr char kCommands[] = "/dev/idroid-hci-in";
inline constexpr char kEvents[] = "/dev/idroid-hci-out";

int open_endpoint(bool commands, int flags);

}  // namespace idroid::bluetooth

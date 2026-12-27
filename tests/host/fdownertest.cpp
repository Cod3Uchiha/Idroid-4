// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of FIOASYNC, F_SETOWN and F_GETOWN (and their ioctls) on a socket: what nginx asks
// of the channel to each worker before it forks one, and gives the worker up if refused.
//   scripts/test-host.sh
#include <sys/un.h>

#include "syscalls.h"

int main() {
  // From XNU's sys/filio.h and sys/fcntl.h.
  enum : uint64_t { fioasync = 0x8004667d, fiosetown = 0x8004667c, fiogetown = 0x4004667b };
  enum { f_getown = 5, f_setown = 6, f_setnosigpipe = 73, f_getnosigpipe = 74 };
  start("fdowner");
  const uint64_t mem = guest_pages(16384);
  int* m = reinterpret_cast<int*>(mem);
  expect("socketpair", result(call(B_socketpair, 1, SOCK_STREAM, 0, mem)), 0);
  const int fd = m[0];
  const long long self = result(call(B_getpid));
  m[4] = 1;
  expect("FIOASYNC on", result(call(B_ioctl, fd, fioasync, mem + 16)), 0);
  expect("no owner", result(call(B_fcntl, fd, f_getown)), 0);
  expect("F_SETOWN", result(call(B_fcntl, fd, f_setown, self)), 0);
  expect("F_GETOWN", result(call(B_fcntl, fd, f_getown)), self);
  const long long alias = result(call(B_dup, fd));
  expect("F_GETOWN of a duplicate", result(call(B_fcntl, alias, f_getown)), self);
  // Data that arrives must not end the process.
  expect("write", write(m[1], "x", 1), 1);
  usleep(50000);
  m[4] = 0;
  expect("FIOSETOWN nobody", result(call(B_ioctl, fd, fiosetown, mem + 16)), 0);
  m[4] = 7;
  expect("FIOGETOWN", result(call(B_ioctl, fd, fiogetown, mem + 16)), 0);
  expect("its owner", m[4], 0);
  m[4] = 0;
  expect("FIOASYNC off", result(call(B_ioctl, fd, fioasync, mem + 16)), 0);
  expect("F_SETOWN of a closed descriptor", result(call(B_fcntl, 700, f_setown, self)), -9);
  expect("FIOASYNC of a closed descriptor", result(call(B_ioctl, 700, fioasync, mem + 16)), -9);
  // XNU looks for no process; a number that is no process's is accepted.
  expect("F_SETOWN of no process", result(call(B_fcntl, fd, f_setown, 99999)), 0);
  expect("F_SETOWN of the lowest number", result(call(B_fcntl, fd, f_setown, static_cast<uint64_t>(INT64_C(-2147483648)))), 0);

  // A datagram socket that connects to a private loopback port is another one on the host, one
  // with a path, which Android can deny its shell. Asked of the host, so that a conversion the
  // kernel gets wrong still fails.
  sockaddr_un un{};
  un.sun_family = AF_UNIX;
  snprintf(un.sun_path, sizeof un.sun_path, "%s/probe", path::root());
  const int probe = socket(AF_UNIX, SOCK_DGRAM, 0);
  if (bind(probe, reinterpret_cast<sockaddr*>(&un), sizeof un) != 0 && (errno == EACCES || errno == EPERM)) {
    puts("skip: no private port here");
    return finish();
  }
  close(probe);
  const long long udp = result(call(B_socket, 2, SOCK_DGRAM, 0));
  expect("F_SETOWN of a UDP socket", result(call(B_fcntl, udp, f_setown, self)), 0);
  expect("F_SETNOSIGPIPE of it", result(call(B_fcntl, udp, f_setnosigpipe, 1)), 0);
  uint8_t* address = reinterpret_cast<uint8_t*>(mem + 64);
  address[0] = 16, address[1] = 2, address[3] = 53, address[4] = 127, address[7] = 1;
  expect("connect to a private port nobody has", result(call(B_connect, udp, mem + 64, 16)), -61 /*ECONNREFUSED*/);
  int domain = 0;
  socklen_t size = sizeof domain;
  getsockopt(static_cast<int>(udp), SOL_SOCKET, SO_DOMAIN, &domain, &size);
  expect("the host's socket is a local one", domain, AF_UNIX);
  expect("its owner after a connect", result(call(B_fcntl, udp, f_getown)), self);
  expect("its F_SETNOSIGPIPE after a connect", result(call(B_fcntl, udp, f_getnosigpipe)), 1);
  return finish();
}

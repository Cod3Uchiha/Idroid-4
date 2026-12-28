// SPDX-License-Identifier: GPL-3.0-or-later

// Reads of a file into guest memory where ikernel may keep pages read-only (memobj.h
// first_protected). Linux answers EFAULT where the first page is one, and otherwise ends the
// read short there; to the guest, for whom the page is writable, that looks like the file's end.
#pragma once
#include <sys/stat.h>
#include <sys/uio.h>

#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>

namespace idroid {

// Whether a read may have ended short because of a protected page: one follows where it stopped,
// or less than 16 bytes on. The copy of some arm64 kernels stops before the first store that
// touches the page, and that store may have begun some bytes before it.
template <typename FirstProtected>
bool stopped_at_protected(const iovec* iov, int count, FirstProtected first_protected) {
  uint64_t near = 16;
  for (int i = 0; i < count && near; ++i) {
    const uint64_t at = reinterpret_cast<uint64_t>(iov[i].iov_base);
    const uint64_t len = std::min<uint64_t>(near, iov[i].iov_len);
    if (len && first_protected(at, len) < at + len) return true;
    near -= len;
  }
  return false;
}

// Only these have more to give after a short read without waiting for it. A file of procfs
// calls itself regular too, but of size 0.
inline bool read_goes_on(int fd) {
  struct stat st;
  return fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size > 0;
}

// read_on(iov, count, done) makes the host's call for what is left, after done bytes. It comes
// before anything is unprotected: at the end of the file it answers 0, and the pages stay as
// they are. iov is changed.
template <typename ReadOn, typename FirstProtected, typename PrepareWrite>
ssize_t read_into_guest(int fd, iovec* iov, int count, ReadOn read_on, FirstProtected first_protected,
                        PrepareWrite prepare_write) {
  size_t done = 0;
  for (;;) {
    ssize_t r = read_on(iov, count, done);
    if (r < 0 && errno == EFAULT) {
      bool prepared = false;
      for (int i = 0; i < count; ++i)
        prepared |= prepare_write(reinterpret_cast<uint64_t>(iov[i].iov_base), iov[i].iov_len);
      if (prepared) r = read_on(iov, count, done);
    }
    if (r <= 0) return done ? static_cast<ssize_t>(done) : r;
    done += static_cast<size_t>(r);
    size_t skip = static_cast<size_t>(r);
    for (; count && skip >= iov->iov_len; ++iov, --count) skip -= iov->iov_len;
    if (!count) return static_cast<ssize_t>(done);
    iov->iov_base = static_cast<char*>(iov->iov_base) + skip;
    iov->iov_len -= skip;
    if (!stopped_at_protected(iov, count, first_protected) || !read_goes_on(fd))
      return static_cast<ssize_t>(done);
  }
}

}  // namespace idroid

# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the haptic descriptor's lifetime rules out of the audio HAL, on this machine."""
from pathlib import Path
import subprocess
import tempfile
import unittest

SOURCE = (Path(__file__).resolve().parents[2] / "guest/audio/idroid_audio.c").read_text()


def body(name):
    start = SOURCE.index("static void %s(" % name)
    depth = 0
    for i in range(SOURCE.index("{", start), len(SOURCE)):
        if SOURCE[i] == "{":
            depth += 1
        elif SOURCE[i] == "}":
            depth -= 1
            if depth == 0:
                return SOURCE[start:i + 1]
    raise AssertionError(name)


def writer():
    """The statements the real-time cycle runs to write a haptic record, as they stand in the file."""
    start = SOURCE.index("atomic_fetch_add(&gHapticWriters, 1);")
    end = SOURCE.index("atomic_fetch_sub(&gHapticWriters, 1);") + len("atomic_fetch_sub(&gHapticWriters, 1);")
    return SOURCE[start:end]


HARNESS = r"""
#define _GNU_SOURCE
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdio.h>
#include <sys/types.h>
#include <unistd.h>

static atomic_int gHaptic = -1;
static atomic_bool gHapticGone = true;
static atomic_int gHapticWriters = 0;
static int gHapticRetired[4];
static int gHapticRetiredCount;

static int opened, closed_count, closed_fds[16], write_calls, next_fd = 100;
static int fake_open(const char *path, int flags, ...) { (void)path; (void)flags; ++opened; return next_fd++; }
static int fake_close(int fd) { closed_fds[closed_count++] = fd; return 0; }
static ssize_t fake_write(int fd, const void *buf, size_t n) { (void)fd; (void)buf; ++write_calls; return (ssize_t)n; }
#define open fake_open
#define close fake_close
#define write fake_write

static char mainBuffer[64];
static unsigned frames = 4;
typedef struct { int mBytesPerFrame; } ASBD;
static const ASBD kActuatorFormat = { 4 };

static void haptic_retire(void);

FUNCTIONS

static void cycle(void) {
  atomic_fetch_add(&gHapticWriters, 1);
  int fd = atomic_load(&gHaptic);
  if (fd >= 0 && write(fd, mainBuffer, (size_t)frames * kActuatorFormat.mBytesPerFrame) < 0 && errno != EAGAIN)
    atomic_store(&gHapticGone, true);
  atomic_fetch_sub(&gHapticWriters, 1);
}

int main(void) {
  // 1. A write in flight keeps the descriptor it loaded open, and it is closed once that write ends.
  atomic_store(&gHaptic, 7);
  atomic_fetch_add(&gHapticWriters, 1);
  atomic_store(&gHaptic, -1);
  gHapticRetired[gHapticRetiredCount++] = 7;
  haptic_retire();
  assert(closed_count == 0);
  atomic_fetch_sub(&gHapticWriters, 1);
  haptic_retire();
  assert(closed_count == 1 && closed_fds[0] == 7);

  // 2. A full list with a write in flight neither replaces the published descriptor nor closes one.
  atomic_store(&gHaptic, 8);
  atomic_fetch_add(&gHapticWriters, 1);
  gHapticRetiredCount = 0;
  for (int i = 0; i < 4; ++i) gHapticRetired[gHapticRetiredCount++] = 50 + i;
  int before = opened;
  haptic_open();
  assert(opened == before);
  assert(atomic_load(&gHaptic) == 8);
  assert(closed_count == 1);
  atomic_fetch_sub(&gHapticWriters, 1);
  haptic_retire();
  assert(closed_count == 5);
  haptic_open();
  assert(opened == before + 1);
  assert(atomic_load(&gHaptic) == next_fd - 1);
  assert(closed_count == 5);  // the replaced one is withdrawn, not closed under a writer
  haptic_retire();
  assert(closed_count == 6 && closed_fds[5] == 8);

  // 3. The cycle writes the published descriptor, and counts itself out of it afterwards.
  atomic_store(&gHaptic, -1);
  atomic_store(&gHapticGone, true);
  write_calls = 0;
  cycle();
  assert(write_calls == 0);
  assert(atomic_load(&gHapticWriters) == 0);
  atomic_store(&gHaptic, 21);
  cycle();
  assert(write_calls == 1);
  assert(atomic_load(&gHapticWriters) == 0);
  return 0;
}
"""


class HapticDescriptorTest(unittest.TestCase):
    def test_descriptor_lifetime(self):
        source = HARNESS.replace("FUNCTIONS", body("haptic_open") + "\n" + body("haptic_retire"))
        assert writer() in SOURCE  # the cycle above is the file's own statements
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "haptic.c"
            path.write_text(source)
            subprocess.run(["cc", "-std=c11", "-Wall", "-Werror", "-o", str(Path(folder) / "haptic"), str(path)],
                           check=True)
            subprocess.run([str(Path(folder) / "haptic")], check=True, timeout=5)


if __name__ == "__main__":
    unittest.main()

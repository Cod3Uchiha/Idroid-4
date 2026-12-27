# SPDX-License-Identifier: GPL-3.0-or-later
"""A CPU lock goes on once the write it waits for is complete, with no interrupt of the device's.

The device raises a completion ring's interrupt only where the guest armed the ring. Of a
completion that comes while the guest is awake the host hears by the guest's retire, or by the
completed_seqno in the ring.
"""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / 'gpu/host/gpu-host.cpp').read_text()


def block(signature):
    start = SOURCE.index(signature)
    depth, end = 1, SOURCE.index('{', start) + 1
    while depth:
        depth += (SOURCE[end] == '{') - (SOURCE[end] == '}')
        end += 1
    return SOURCE[start:end]


PREAMBLE = r"""
#include <algorithm>
#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <thread>
#include <vector>
#include "gpu/host/queue_waiters.hpp"
#include "gpu/host/surface_writes.hpp"
using idroid::QueueWaiters;
using idroid::SurfaceWrites;
constexpr int32_t kIOReturnSuccess = 0, kIOReturnAborted = 1, kIOReturnBadArgument = 2;
constexpr unsigned RGFX_CONTEXT_OBJ_ID_SHIFT = 40, RGFX_CMD_SURFACE_DOWNLOAD = 1, RGFX_EVT_COMPLETE = 2,
                   RGFX_STATUS_OK = 0, kRgfxAccelMethodSurfaceRetire = 3;
constexpr uint64_t kSurfaceGenAt = 0, kCompletedSeqno = 0;
struct RgfxSurfaceDownload { struct { uint32_t type; } header; uint64_t block_offset; };
template <class T> const T& bytes_of(const T& t) { return t; }
uint32_t status_of(const std::vector<uint8_t>&) { return RGFX_STATUS_OK; }
void store64(volatile uint8_t* at, uint64_t v) { __atomic_store_n(reinterpret_cast<volatile uint64_t*>(at), v, __ATOMIC_RELEASE); }
uint64_t load64(volatile uint8_t* at) { return __atomic_load_n(reinterpret_cast<volatile uint64_t*>(at), __ATOMIC_ACQUIRE); }
void say(const char* line, ...) { fputs(line, stderr); fputc(10, stderr); }
bool peer_gone(int) { return false; }
struct Queue { struct { uint64_t obj_id = 0, complete_offset = 0; } create; uint64_t completed = 0; };
struct Client { uint64_t context = 1; std::vector<Queue> queues; };
struct SurfaceBlock {
  uint64_t offset = 0, serial = 1, cpu_gen = 0;
  bool making = false, releasing = false, syncing = false, written = false;
  SurfaceWrites::List writes;
};
struct Host {
  std::mutex surface_lock_, lock_;
  std::condition_variable surface_changed_;
  std::map<uint32_t, SurfaceBlock> surfaces_;
  std::map<uint64_t, std::unique_ptr<Client>> clients_;
  QueueWaiters queue_waiters_;
  SurfaceWrites surface_writes_;
  uint64_t region_words[8] = {};
  volatile uint8_t* region_ = reinterpret_cast<volatile uint8_t*>(region_words);
  uint64_t surface_locks_ = 0, surface_downloads_ = 0;
  uint32_t surface_waits_out_ = 0, surface_downloads_refused_ = 0, surface_retire_waiters_ = 0;
  template <class M, class Gone>
  int32_t post(const M&, unsigned, std::vector<uint8_t>*, void*, Gone) { return kIOReturnSuccess; }
"""
TESTS = r"""
};
int main() {
  constexpr uint64_t kQueue = (uint64_t{1} << RGFX_CONTEXT_OBJ_ID_SHIFT) | 9, kOther = kQueue + 1;
  Host h;
  auto& c = *(h.clients_[1] = std::make_unique<Client>());
  c.queues.resize(2);
  c.queues[0].create.obj_id = kQueue, c.queues[0].completed = 4;
  c.queues[0].create.complete_offset = 16, c.queues[1].create.complete_offset = 24;
  c.queues[1].create.obj_id = kOther;
  SurfaceBlock& b = h.surfaces_[7];
  b.written = true;
  h.surface_writes_.add(b.writes, kQueue, 6);
  std::atomic<bool> done{false};
  std::thread cpu([&] { assert(h.surface_lock(-1, 7, true) == kIOReturnSuccess); done = true; });
  for (bool syncing = false; !syncing;) {
    std::lock_guard<std::mutex> hold(h.surface_lock_);
    syncing = b.syncing;
  }
  auto within = [&](int ms) {
    for (; ms > 0 && !done; ms -= 10) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    return done.load();
  };
  // An earlier buffer's retire, and another queue's, are not its write's.
  assert(h.retire(c, kQueue, 5) == kIOReturnSuccess && h.retire(c, kOther, 6) == kIOReturnSuccess);
  assert(!within(200) && "the lock waits for its own write");
  assert(h.retire(c, kQueue, 6) == kIOReturnSuccess);
  const bool in_time = within(1500);
  cpu.join();
  assert(in_time && "a CPU lock slept on after the write it waits for had retired");
  // A late retire takes nothing back.
  c.queues[0].completed = 9;
  assert(h.retire(c, kQueue, 8) == kIOReturnSuccess && c.queues[0].completed == 9);
  // The process retires nothing: the lock sees the completion in the ring by itself, one that
  // comes while it waits and one that is there before it.
  h.surface_writes_.add(b.writes, kQueue, 10);
  b.written = true, done = false;
  std::thread silent([&] { assert(h.surface_lock(-1, 7, true) == kIOReturnSuccess); done = true; });
  assert(!within(200) && "the lock waits for its own write");
  store64(h.region_ + 16, 10);
  const bool went_on = within(1500);
  silent.join();
  assert(went_on && "a CPU lock waited out its time with the completion in the ring");
  h.surface_writes_.add(b.writes, kQueue, 11);
  store64(h.region_ + 16, 11);
  const auto from = std::chrono::steady_clock::now();
  assert(h.surface_lock(-1, 7, true) == kIOReturnSuccess);
  assert(std::chrono::steady_clock::now() - from < std::chrono::milliseconds(80));
}
"""


class SurfaceRetire(unittest.TestCase):
    def test_retire_lets_the_waiting_cpu_lock_go_on(self):
        retire = block('      case kRgfxAccelMethodSurfaceRetire: {')
        code = (PREAMBLE + block('  bool still_runs(') + block('  int32_t surface_lock(int fd,')
                + '\n  int32_t retire(Client& c, uint64_t queue, uint64_t seqno) {\n'
                  '    (void)c;\n    const uint64_t in[2] = {queue, seqno};\n    const uint32_t n_in = 2;\n'
                  '    switch (kRgfxAccelMethodSurfaceRetire) {\n' + retire + '\n    }\n    return -1;\n  }\n' + TESTS)
        with tempfile.TemporaryDirectory() as temporary:
            binary = str(Path(temporary) / 'surface-retire')
            subprocess.run([os.environ.get('CXX', 'c++'), '-x', 'c++', '-std=c++20', '-O1', '-g', '-UNDEBUG',
                            '-pthread', '-fsanitize=thread', '-I', str(ROOT), '-', '-o', binary],
                           input=code, text=True, check=True, timeout=90)
            result = subprocess.run([binary], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout)


if __name__ == '__main__':
    unittest.main()

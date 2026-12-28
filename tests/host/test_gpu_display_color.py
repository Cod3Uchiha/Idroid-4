# SPDX-License-Identifier: GPL-3.0-or-later
"""Verifies gpu-host display colour staging, baked-matrix reporting, and kernel RPC ordering."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOST = (ROOT / 'gpu/host/gpu-host.cpp').read_text()
GPU_CPP = (ROOT / 'kernel/gpu.cpp').read_text()


def extract_method(source: str, signature: str) -> str:
    start = source.index(signature)
    brace = source.index('{', start)
    depth = 0
    for i in range(brace, len(source)):
        if source[i] == '{':
            depth += 1
        elif source[i] == '}':
            depth -= 1
            if depth == 0:
                return source[start:i + 1] + '\n'
    raise AssertionError(f'unclosed method: {signature}')


HOST_SETUP = r"""
#include <algorithm>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>

constexpr int32_t kIOReturnSuccess = 0;
constexpr int32_t kIOReturnUnsupported = -1;
constexpr uint64_t RGFX_FEATURE_DISPLAY_COLOR = 1ull << 0;
constexpr uint32_t RGFX_CMD_DISPLAY_COLOR = 1;
constexpr uint32_t RGFX_COLOR_PRE_GAMMA = 1;
constexpr uint32_t RGFX_COLOR_MATRIX = 2;
constexpr uint32_t RGFX_COLOR_POST_GAMMA = 3;
constexpr uint32_t RGFX_COLOR_PART_ENTRIES = 64;

struct RgfxMsgHeader { uint32_t type = 0; };
struct RgfxColorEntry { uint32_t r, g, b, a; };
struct RgfxDisplayColor {
  RgfxMsgHeader header;
  uint32_t display, transaction_id, stage, entry_count, first_entry, part_entries;
};
struct ControlMessage { const uint8_t* data; size_t size; };
template <class T> ControlMessage bytes_of(const T& v) {
  return {reinterpret_cast<const uint8_t*>(&v), sizeof v};
}

struct FakeDisplayOut {
  bool visible = true;
  bool defers = true;
  bool color_applied = false;
  float baked_matrix[9] = {1, 0, 0, 0, 1, 0, 0, 0, 1};
  int state_updates = 0;
  bool showing() const { return visible; }
  bool defers_color() const { return defers; }
  void set_color_state(bool v, const float m[9]) {
    color_applied = v;
    memcpy(baked_matrix, m, sizeof baked_matrix);
    ++state_updates;
  }
};

struct FakeWarm {
  bool visible = true;
  void on_visibility(bool s) { visible = s; }
};

struct Host {
  FakeDisplayOut out;
  FakeDisplayOut* display_out_ = &out;
  FakeWarm warm_;
  uint64_t taken_ = RGFX_FEATURE_DISPLAY_COLOR;
  std::mutex present_lock_;
  bool device_ready_ = true;
  bool color_have_ = false;
  bool color_pushed_active_ = false;
  bool color_luts_loaded_ = false;
  uint32_t color_tx_id_ = 0;
  float color_matrix_[9] = {};
  float color_pushed_matrix_[9] = {};

  std::vector<uint32_t> posted_types;
  std::vector<std::pair<uint32_t, uint32_t>> posted_stages;

  void post(ControlMessage msg) {
    assert(msg.size >= sizeof(RgfxDisplayColor));
    RgfxDisplayColor head{};
    memcpy(&head, msg.data, sizeof head);
    posted_types.push_back(head.header.type);
    posted_stages.emplace_back(head.stage, head.entry_count);
  }
"""

HOST_TESTS = r"""
};

static bool same_mat(const float a[9], const float b[9]) {
  return memcmp(a, b, sizeof(float) * 9) == 0;
}

int main() {
  const float kWarm[9] = {1.0f, 0, 0, 0, 0.9f, 0, 0, 0, 0.7f};
  const float kWarm2[9] = {1.0f, 0, 0, 0, 0.85f, 0, 0, 0, 0.6f};
  const float kIdentity[9] = {1, 0, 0, 0, 1, 0, 0, 0, 1};

  // 1. Mixed-version safety: before any matrix is received (color_have_ == false), GPU must
  // never advertise kDisplayColorApplied, even when defers_color() is true.
  {
    Host h;
    h.on_display_showing(true, true);
    assert(!h.out.color_applied);
    {
      std::lock_guard<std::mutex> hold(h.present_lock_);
      h.sync_display_color_locked(/*claim_now=*/true);
    }
    assert(!h.out.color_applied);
    assert(same_mat(h.out.baked_matrix, kIdentity));
    assert(h.posted_types.empty());
  }

  // 2. Stage-only delivery & baked matrix reporting: set_display_color stages PRE_GAMMA,
  // POST_GAMMA, and MATRIX for the next guest swap without mutating DisplayOut's baked
  // matrix until post_present claims it (`claim_now=true`).
  {
    Host h;
    assert(h.set_display_color(kWarm) == kIOReturnSuccess);
    assert(h.color_have_);
    assert(h.color_pushed_active_);
    assert(!h.out.color_applied);
    assert(same_mat(h.out.baked_matrix, kIdentity));
    assert(!h.posted_types.empty());
    for (uint32_t t : h.posted_types) assert(t == RGFX_CMD_DISPLAY_COLOR);

    // Identical matrix does not restage.
    const size_t after_first = h.posted_types.size();
    assert(h.set_display_color(kWarm) == kIOReturnSuccess);
    assert(h.posted_types.size() == after_first);

    // Next guest swap posts with claim_now=true: DisplayOut receives kWarm as baked matrix.
    {
      std::lock_guard<std::mutex> hold(h.present_lock_);
      h.sync_display_color_locked(/*claim_now=*/true);
    }
    assert(h.out.color_applied);
    assert(same_mat(h.out.baked_matrix, kWarm));

    // Updating to kWarm2 stages only the MATRIX stage and leaves DisplayOut's baked matrix on
    // kWarm until the next guest present claims it (so in-flight frames stay accurate and
    // idle SurfaceFlinger relative fallback computes kWarm2 * kWarm^-1).
    h.posted_stages.clear();
    const int updates_before = h.out.state_updates;
    assert(h.set_display_color(kWarm2) == kIOReturnSuccess);
    assert(h.posted_stages.size() == 1);
    assert(h.posted_stages[0].first == RGFX_COLOR_MATRIX && h.posted_stages[0].second == 3);
    assert(h.out.state_updates == updates_before);
    assert(same_mat(h.out.baked_matrix, kWarm));

    // Next guest swap claims kWarm2.
    {
      std::lock_guard<std::mutex> hold(h.present_lock_);
      h.sync_display_color_locked(/*claim_now=*/true);
    }
    assert(same_mat(h.out.baked_matrix, kWarm2));

    // Returning to neutral clears all three stages, leaves baked_matrix on kWarm2 until the
    // next swap, then reports kIdentity once that neutral frame is posted.
    h.posted_stages.clear();
    assert(h.set_display_color(kIdentity) == kIOReturnSuccess);
    assert(!h.color_pushed_active_);
    assert(h.posted_stages.size() == 3);
    for (auto [stage, count] : h.posted_stages) assert(count == 0);
    assert(same_mat(h.out.baked_matrix, kWarm2));

    {
      std::lock_guard<std::mutex> hold(h.present_lock_);
      h.sync_display_color_locked(/*claim_now=*/true);
    }
    assert(h.out.color_applied);
    assert(same_mat(h.out.baked_matrix, kIdentity));
  }

  // 3. Dropping defers_color immediately clears kDisplayColorApplied, baked matrix, and GPU stages.
  {
    Host h;
    assert(h.set_display_color(kWarm) == kIOReturnSuccess);
    {
      std::lock_guard<std::mutex> hold(h.present_lock_);
      h.sync_display_color_locked(/*claim_now=*/true);
    }
    assert(h.out.color_applied && h.color_pushed_active_);
    h.out.defers = false;
    h.on_display_showing(true, false);
    assert(!h.out.color_applied);
    assert(same_mat(h.out.baked_matrix, kIdentity));
    assert(!h.color_pushed_active_);
  }

  return 0;
}
"""

KERNEL_SETUP = r"""
#include <array>
#include <atomic>
#include <cassert>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace idroid {
namespace gpulink {
enum Op : uint32_t { kDisplayColor = 24 };
}
constexpr int32_t kIOReturnUnsupported = -536870201;

namespace gpu {
std::string g_host = "@color-order-test";
std::mutex g_color_lock;
bool g_color_unsupported = false;
bool g_color_sent = false;
bool g_color_in_flight = false;
bool g_color_pending = false;
float g_color_last[9] = {};
float g_color_next[9] = {};

struct FakeRpc {
  std::mutex lock;
  std::condition_variable cv;
  int active = 0;
  int max_active = 0;
  bool block_next = false;
  bool in_blocked = false;
  bool release_blocked = false;
  int32_t next_result = 0;
  std::vector<std::array<float, 9>> received;
} g_rpc;

int32_t any_call(gpulink::Op op, std::initializer_list<uint64_t> args) {
  assert(op == gpulink::kDisplayColor);
  assert(args.size() == 9);
  std::array<float, 9> mat{};
  size_t idx = 0;
  for (uint64_t v : args) {
    uint32_t bits = static_cast<uint32_t>(v);
    memcpy(&mat[idx++], &bits, sizeof bits);
  }
  std::unique_lock<std::mutex> hold(g_rpc.lock);
  ++g_rpc.active;
  if (g_rpc.active > g_rpc.max_active) g_rpc.max_active = g_rpc.active;
  bool should_block = g_rpc.block_next;
  g_rpc.block_next = false;
  if (should_block) {
    g_rpc.in_blocked = true;
    g_rpc.cv.notify_all();
    g_rpc.cv.wait(hold, [] { return g_rpc.release_blocked; });
    g_rpc.in_blocked = false;
    g_rpc.release_blocked = false;
  }
  const int32_t r = g_rpc.next_result;
  g_rpc.next_result = 0;
  if (r == 0) g_rpc.received.push_back(mat);
  --g_rpc.active;
  return r;
}
"""

KERNEL_TESTS = r"""
}  // namespace gpu
}  // namespace idroid

static bool eq(const std::array<float, 9>& a, const float b[9]) {
  return memcmp(a.data(), b, sizeof(float) * 9) == 0;
}

int main() {
  using namespace idroid::gpu;
  const float kA[9] = {1, 0, 0, 0, 1, 0, 0, 0, 1};
  const float kB[9] = {1, 0, 0, 0, 0.9f, 0, 0, 0, 0.7f};
  const float kC[9] = {1, 0, 0, 0, 0.85f, 0, 0, 0, 0.6f};
  const float kD[9] = {1, 0, 0, 0, 0.8f, 0, 0, 0, 0.5f};

  // 1. Deliver A, then dedup identical A.
  assert(color_matrix(kA));
  assert(color_matrix(kA));
  assert(g_rpc.received.size() == 1 && eq(g_rpc.received[0], kA));

  // 2. Concurrent A -> B (in-flight) -> A race: thread 2 returning to A while B is in flight
  // must NOT be deduplicated against stale g_color_last (A); gpu-host must receive B then A
  // strictly sequentially with zero overlapping RPCs.
  {
    std::lock_guard<std::mutex> hold(g_rpc.lock);
    g_rpc.block_next = true;
  }
  std::thread t1([&] { assert(color_matrix(kB)); });
  {
    std::unique_lock<std::mutex> hold(g_rpc.lock);
    g_rpc.cv.wait(hold, [] { return g_rpc.in_blocked; });
  }
  assert(color_matrix(kA));  // queues A behind in-flight B and returns immediately
  {
    std::lock_guard<std::mutex> hold(g_rpc.lock);
    g_rpc.release_blocked = true;
    g_rpc.cv.notify_all();
  }
  t1.join();
  assert(g_rpc.max_active == 1);
  assert(g_rpc.received.size() == 3);
  assert(eq(g_rpc.received[1], kB));
  assert(eq(g_rpc.received[2], kA));

  // 3. Coalescing: B in flight, C then D queued -> delivers B then D (C coalesced).
  {
    std::lock_guard<std::mutex> hold(g_rpc.lock);
    g_rpc.block_next = true;
  }
  std::thread t2([&] { assert(color_matrix(kB)); });
  {
    std::unique_lock<std::mutex> hold(g_rpc.lock);
    g_rpc.cv.wait(hold, [] { return g_rpc.in_blocked; });
  }
  assert(color_matrix(kC));
  assert(color_matrix(kD));
  {
    std::lock_guard<std::mutex> hold(g_rpc.lock);
    g_rpc.release_blocked = true;
    g_rpc.cv.notify_all();
  }
  t2.join();
  assert(g_rpc.max_active == 1);
  assert(g_rpc.received.size() == 5);
  assert(eq(g_rpc.received[3], kB));
  assert(eq(g_rpc.received[4], kD));

  // 4. Transient error clears g_color_sent so retrying the same matrix succeeds.
  {
    std::lock_guard<std::mutex> hold(g_rpc.lock);
    g_rpc.next_result = -5;
  }
  assert(!color_matrix(kC));
  assert(color_matrix(kC));
  assert(g_rpc.received.size() == 6 && eq(g_rpc.received[5], kC));

  // 5. kIOReturnUnsupported latches g_color_unsupported and suppresses future calls.
  {
    std::lock_guard<std::mutex> hold(g_rpc.lock);
    g_rpc.next_result = idroid::kIOReturnUnsupported;
  }
  assert(!color_matrix(kA));
  assert(!color_matrix(kB));
  assert(g_rpc.received.size() == 6);

  return 0;
}
"""


def run_cpp_test(code: str, name: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        binary = str(Path(tmp) / name)
        subprocess.run(
            [
                os.environ.get('CXX', 'c++'),
                '-x', 'c++', '-std=c++17', '-O1', '-g', '-UNDEBUG',
                '-Wall', '-Wextra', '-Werror',
                '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                '-pthread', '-', '-o', binary,
            ],
            input=code,
            text=True,
            check=True,
            timeout=90,
        )
        subprocess.run([binary], check=True, timeout=15)


class GpuDisplayColor(unittest.TestCase):
    def test_no_rgfx_present_keep_in_gpu_host(self):
        code_lines = [line.split('//', 1)[0] for line in HOST.splitlines()]
        self.assertNotIn('RGFX_PRESENT_KEEP', '\n'.join(code_lines))

    def test_display_color_state_machine(self):
        methods = ''.join(
            extract_method(HOST, sig)
            for sig in (
                '  static uint32_t float_bits(',
                '  static bool is_neutral_matrix(',
                '  static const std::vector<RgfxColorEntry>& srgb_to_linear_lut(',
                '  static const std::vector<RgfxColorEntry>& linear_to_srgb_lut(',
                '  void post_display_color_stage_locked(',
                '  void sync_display_color_locked(',
                '  int32_t set_display_color(',
                '  void on_display_showing(',
            )
        )
        run_cpp_test(HOST_SETUP + methods + HOST_TESTS, 'display-color-test')

    def test_kernel_color_matrix_ordering(self):
        fn = extract_method(GPU_CPP, 'bool color_matrix(const float m[9])')
        run_cpp_test(KERNEL_SETUP + fn + KERNEL_TESTS, 'color-order-test')


if __name__ == '__main__':
    unittest.main()

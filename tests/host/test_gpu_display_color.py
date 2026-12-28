# SPDX-License-Identifier: GPL-3.0-or-later
"""Verifies gpu-host display colour ownership, held-surface redraw safety, and SwapImages hooks."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
HOST = (ROOT / 'gpu/host/gpu-host.cpp').read_text()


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


SETUP = r"""
#include <algorithm>
#include <cassert>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <functional>
#include <map>
#include <mutex>
#include <thread>
#include <vector>

constexpr int32_t kIOReturnSuccess = 0;
constexpr int32_t kIOReturnUnsupported = -1;
constexpr uint64_t RGFX_FEATURE_DISPLAY_COLOR = 1ull << 0;
constexpr uint32_t RGFX_CMD_DISPLAY_COLOR = 1;
constexpr uint32_t RGFX_CMD_PRESENT_SURFACE = 2;
constexpr uint32_t RGFX_PRESENT_KEEP = 1;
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
struct RgfxPresentSurface {
  RgfxMsgHeader header;
  uint32_t iosurface_id, transaction_id, flags;
};
struct ControlMessage { const uint8_t* data; size_t size; };
template <class T> ControlMessage bytes_of(const T& v) {
  return {reinterpret_cast<const uint8_t*>(&v), sizeof v};
}

static uint64_t g_now_ns = 1000000000ull;
static uint64_t record_now_ns() { return g_now_ns; }

struct FakeDisplayOut {
  bool visible = true;
  bool defers = true;
  bool color_applied = false;
  std::vector<uint64_t> kept_posted, kept_drawn, kept_forgotten;
  bool showing() const { return visible; }
  bool defers_color() const { return defers; }
  void set_color_applied(bool v) { color_applied = v; }
  void note_kept_presented(uint64_t token) { kept_posted.push_back(token); }
  void forget_kept_presented(uint64_t token) { kept_forgotten.push_back(token); }
  void note_kept_drawn(uint64_t token) { kept_drawn.push_back(token); }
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
  static constexpr int64_t kColorHoldWindowNs = 2000000000LL;
  int present_drawn_ms_ = 200;
  enum class CopyState : uint8_t { kPending, kDrawn, kRefused };
  std::mutex present_lock_;
  std::condition_variable copy_changed_;
  std::map<uint64_t, CopyState> copies_;
  std::map<uint64_t, uint32_t> presents_;
  uint32_t present_ids_ = 0;
  uint32_t shown_surface_ = 42;
  bool device_ready_ = true;
  bool shown_held_ = false;
  bool kept_in_flight_ = false;
  bool color_have_ = false;
  bool color_pushed_active_ = false;
  bool color_luts_loaded_ = false;
  bool color_pending_keep_ = false;
  bool color_rekeep_ = false;
  int64_t color_hold_until_ns_ = 0;
  uint64_t kept_tokens_ = 0;
  uint32_t color_tx_id_ = 0;
  float color_matrix_[9] = {};
  float color_pushed_matrix_[9] = {};

  uint64_t next_seqno_ = 100;
  int color_stage_posts = 0;
  int kept_posts = 0;
  std::function<void(uint64_t seqno)> on_kept_post;

  void post(ControlMessage) { ++color_stage_posts; }
  template <class Fn>
  void post(ControlMessage, int, void*, uint64_t* seqno, Fn) {
    *seqno = ++next_seqno_;
    ++kept_posts;
    if (on_kept_post) on_kept_post(*seqno);
  }
"""

TESTS = r"""
};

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
    assert(h.kept_posts == 0);
  }

  // 2. Released surface safety: when shown_held_ == false (previous swap returned copied=1 /
  // Result::Released), set_display_color stages the matrix and opens the hold window, but MUST
  // NOT post RGFX_PRESENT_KEEP or claim kDisplayColorApplied before a rendered frame takes over.
  {
    Host h;
    h.shown_held_ = false;
    assert(h.set_display_color(kWarm) == kIOReturnSuccess);
    assert(h.color_have_);
    assert(h.color_pushed_active_);
    assert(h.kept_posts == 0);
    assert(h.out.kept_posted.empty());
    assert(!h.out.color_applied);
    assert(h.color_hold_until_ns_ == static_cast<int64_t>(g_now_ns) + Host::kColorHoldWindowNs);

    // Next guest swap posts with claim_now=true: now GPU claims colour ownership.
    {
      std::lock_guard<std::mutex> hold(h.present_lock_);
      h.sync_display_color_locked(/*claim_now=*/true);
    }
    assert(h.out.color_applied);
  }

  // 3. Held surface redraw + SwapImages tracking: when shown_held_ == true, set_display_color
  // posts RGFX_PRESENT_KEEP, registers note_kept_presented before posting, waits for kDrawn,
  // records note_kept_drawn, and advertises kDisplayColorApplied.
  {
    Host h;
    h.shown_held_ = true;
    std::thread completer;
    h.on_kept_post = [&](uint64_t seqno) {
      assert(h.out.kept_posted.size() == 1 && h.out.kept_drawn.empty());
      completer = std::thread([&h, seqno] {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        std::lock_guard<std::mutex> hold(h.present_lock_);
        auto it = h.copies_.find(seqno);
        assert(it != h.copies_.end());
        it->second = Host::CopyState::kDrawn;
        h.copy_changed_.notify_all();
      });
    };
    assert(h.set_display_color(kWarm) == kIOReturnSuccess);
    completer.join();
    assert(h.kept_posts == 1);
    assert(h.out.kept_posted.size() == 1);
    assert(h.out.kept_drawn == h.out.kept_posted);
    assert(h.out.kept_forgotten.empty());
    assert(h.out.color_applied);
    assert(!h.kept_in_flight_);
    assert(h.shown_held_);
  }

  // 4. Refused kept redraw calls forget_kept_presented and drops shown_held_.
  {
    Host h;
    h.shown_held_ = true;
    std::thread completer;
    h.on_kept_post = [&](uint64_t seqno) {
      completer = std::thread([&h, seqno] {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
        std::lock_guard<std::mutex> hold(h.present_lock_);
        h.copies_[seqno] = Host::CopyState::kRefused;
        h.copy_changed_.notify_all();
      });
    };
    assert(h.set_display_color(kWarm2) == kIOReturnSuccess);
    completer.join();
    assert(h.out.kept_posted.size() == 1);
    assert(h.out.kept_forgotten == h.out.kept_posted);
    assert(h.out.kept_drawn.empty());
    assert(!h.shown_held_);
  }

  // 5. Matrix arriving while a guest present is already in flight defers kept redraw via
  // color_pending_keep_ instead of overlapping with copies_.
  {
    Host h;
    h.shown_held_ = false;
    h.copies_[999] = Host::CopyState::kPending;
    assert(h.set_display_color(kWarm) == kIOReturnSuccess);
    assert(h.kept_posts == 0);
    assert(h.color_pending_keep_);
    assert(h.color_hold_until_ns_ > static_cast<int64_t>(g_now_ns));
  }

  // 6. Initial neutral matrix does not open the hold window (steady-state stays on Released).
  {
    Host h;
    assert(h.set_display_color(kIdentity) == kIOReturnSuccess);
    assert(h.color_have_);
    assert(!h.color_pushed_active_);
    assert(h.color_hold_until_ns_ == 0);
    assert(h.kept_posts == 0);
  }

  return 0;
}
"""


class GpuDisplayColor(unittest.TestCase):
    def test_display_color_state_machine(self):
        methods = ''.join(
            extract_method(HOST, sig)
            for sig in (
                '  static uint32_t float_bits(',
                '  static bool is_neutral_matrix(',
                '  static const std::vector<RgfxColorEntry>& srgb_to_linear_lut(',
                '  static const std::vector<RgfxColorEntry>& linear_to_srgb_lut(',
                '  void post_display_color_stage_locked(',
                '  uint64_t post_present_kept(',
                '  void present_kept_locked(',
                '  bool sync_display_color_locked(',
                '  int32_t set_display_color(',
                '  void on_display_showing(',
            )
        )
        code = SETUP + methods + TESTS
        with tempfile.TemporaryDirectory() as tmp:
            binary = str(Path(tmp) / 'display-color-test')
            subprocess.run(
                [
                    os.environ.get('CXX', 'c++'),
                    '-x', 'c++', '-std=c++17', '-O1', '-g', '-UNDEBUG', '-pthread',
                    '-Wall', '-Wextra', '-Werror',
                    '-fsanitize=address,undefined', '-fno-omit-frame-pointer',
                    '-', '-o', binary,
                ],
                input=code,
                text=True,
                check=True,
                timeout=90,
            )
            subprocess.run([binary], check=True, timeout=15)


if __name__ == '__main__':
    unittest.main()

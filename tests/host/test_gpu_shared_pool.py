# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for the Android Shared pool lifecycle in kernel/gpu.cpp and gpu/host/gpu-host.cpp.

Exercises the real fork cleanup (before_fork / after_fork / reset_after_fork) and the
generation/owner-pinned connection guards (take_connection / take_ordered) extracted directly
from kernel/gpu.cpp, plus protocol checks on gpu-host.cpp and the GPU link contract.
"""

from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
GPU_CPP = ROOT / "kernel/gpu.cpp"
GPU_HOST = ROOT / "gpu/host/gpu-host.cpp"
GPU_LINK = ROOT / "kernel/gpu_link.h"
GPU_DOC = ROOT / "docs/contracts/gpu.md"


def extract_function(text: str, signature: str) -> str:
    start = text.index(signature)
    brace = text.index("{", start)
    end, depth = brace + 1, 1
    while depth:
        depth += (text[end] == "{") - (text[end] == "}")
        end += 1
    return text[start:end]


class GpuSharedPoolLifecycleTest(unittest.TestCase):
    def test_fork_cleanup_and_generation_guard(self):
        compiler = shutil.which("c++")
        if not compiler:
            self.skipTest("requires a host C++ compiler")
        gpu = GPU_CPP.read_text(encoding="utf-8")
        before_fork = extract_function(gpu, "void before_fork()")
        after_fork = extract_function(gpu, "void after_fork(bool child)")
        reset_after_fork = extract_function(gpu, "void reset_after_fork()")
        take_connection = extract_function(gpu, "int take_connection(")
        take_ordered = extract_function(gpu, "int take_ordered(")

        source = r'''
#include <algorithm>
#include <atomic>
#include <bit>
#include <cassert>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <map>
#include <mutex>
#include <new>
#include <string>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#include <vector>

#include "kernel/gpu_link.h"

namespace idroid {
namespace gpulink {
struct ShmRpc { uint8_t pad[64]; };
inline void shm_rpc_close(ShmRpc*) {}
}  // namespace gpulink
void logf(const char*, ...) {}
namespace fileport { constexpr int kPrivate = 64; }
namespace vm {
struct ReleaseRecord { uint64_t va; uint64_t size; };
std::vector<ReleaseRecord> g_releases;
void release(uint64_t va, uint64_t size) {
  g_releases.push_back({va, size});
  void* r = mmap(reinterpret_cast<void*>(va), size, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
  assert(r != MAP_FAILED);
}
}  // namespace vm

namespace gpu {
struct Record { uint64_t region_size = 64 * 1024; };
Record g_record{};
std::string g_host = "@pool-test";
std::mutex g_lock, g_connect_lock, g_ordered_lock, g_plain_lock, g_ram_lock, g_calls_lock;
int g_ram_fd = -1;
uint64_t g_ram_size = 0;
struct CallStats {};
CallStats g_calls{};
std::vector<int> g_idle, g_busy, g_connecting;
int g_ordered_fd = -1;
gpulink::ShmRpc* g_ordered_rpc = nullptr;
bool g_ordered_busy = false;
bool g_one_way = false;
bool g_shm_rpc_supported = false;
std::atomic<bool> g_ordered_dirty{false};
uint64_t g_context = 0;
std::vector<uint64_t> g_queues;
int g_region_fd = -1;
uint64_t g_client = 0, g_key = 0;
uint32_t g_generation = 0;
std::map<uint64_t, uint64_t> g_blocks;
struct PoolBlock { uint64_t va; uint64_t size; };
std::map<uint64_t, PoolBlock> g_pool_blocks;
uint64_t g_window = 0;
int g_opens = 0;
std::atomic<uint32_t> g_refusals_val{0};
std::atomic<uint32_t>* g_refusals = &g_refusals_val;

int g_dial_calls = 0;
int dial() { ++g_dial_calls; return -1; }
void close_plain() {}
bool owns_low_ram_fd() { return false; }
void give_back() {}
bool exchange(int, const gpulink::Request&, const void*, gpulink::Reply&,
              std::vector<uint8_t>&, int* = nullptr, bool* = nullptr) { return false; }
enum class ShmUpgrade { kOk, kFallback, kBroken };
ShmUpgrade attach_shm_rpc(int, gpulink::ShmRpc**) { return ShmUpgrade::kFallback; }
''' + "\n" + take_connection + "\n" + take_ordered + "\n" + before_fork + "\n" + after_fork + "\n" + reset_after_fork + r'''
}  // namespace gpu
}  // namespace idroid

int main() {
  using namespace idroid::gpu;
  // 1. Generation/owner guard: a close + reopen between unmap and send must not reuse
  // the reopened client's socket or dial a new one.
  int pipe_a[2], pipe_b[2];
  assert(pipe(pipe_a) == 0 && pipe(pipe_b) == 0);
  g_opens = 1;
  g_generation = 7;
  g_client = 101;
  g_ordered_fd = pipe_a[0];
  g_idle.push_back(pipe_b[0]);

  uint32_t out_gen = 0;
  uint64_t out_owner = 0;
  idroid::gpulink::ShmRpc* out_rpc = nullptr;
  uint32_t stale_gen = 6;
  uint64_t stale_owner = 99;
  assert(take_ordered(&out_gen, &out_owner, &out_rpc, true, &stale_gen, &stale_owner) == -3);
  assert(take_connection(&out_gen, &out_owner, false, &stale_gen, &stale_owner) == -3);
  // Same generation but reopened client id must also be rejected.
  uint32_t cur_gen = 7;
  uint64_t wrong_owner = 100;
  assert(take_ordered(&out_gen, &out_owner, &out_rpc, true, &cur_gen, &wrong_owner) == -3);
  assert(take_connection(&out_gen, &out_owner, false, &cur_gen, &wrong_owner) == -3);
  assert(g_dial_calls == 0);

  // Matching generation and owner succeeds without dialing.
  uint64_t cur_owner = 101;
  int got_ord = take_ordered(&out_gen, &out_owner, &out_rpc, true, &cur_gen, &cur_owner);
  assert(got_ord == pipe_a[0] && out_gen == 7 && out_owner == 101);
  g_ordered_busy = false;
  int got_conn = take_connection(&out_gen, &out_owner, false, &cur_gen, &cur_owner);
  assert(got_conn == pipe_b[0] && out_gen == 7 && out_owner == 101);
  g_busy.clear();
  g_idle.push_back(pipe_b[0]);

  // 2. Fork lifecycle: child drops inherited writable pool mappings and clears g_pool_blocks
  // without touching parent's mapping or sending PoolGive.
  const size_t kLen = 64 * 1024;
  char tmpl[] = "/tmp/idroid-pool-fork-XXXXXX";
  int backing = mkstemp(tmpl);
  assert(backing >= 0);
  unlink(tmpl);
  assert(ftruncate(backing, kLen) == 0);
  void* va = mmap(nullptr, kLen, PROT_READ | PROT_WRITE, MAP_SHARED, backing, 0);
  assert(va != MAP_FAILED);
  volatile uint32_t* words = static_cast<volatile uint32_t*>(va);
  words[0] = 0x11223344u;
  g_pool_blocks[0x20000] = {reinterpret_cast<uint64_t>(va), kLen};

  before_fork();
  pid_t pid = fork();
  assert(pid >= 0);
  after_fork(pid == 0);
  if (pid == 0) {
    idroid::vm::g_releases.clear();
    reset_after_fork();
    assert(g_pool_blocks.empty());
    assert(idroid::vm::g_releases.size() == 1);
    assert(idroid::vm::g_releases[0].va == reinterpret_cast<uint64_t>(va));
    assert(idroid::vm::g_releases[0].size == kLen);
    assert(g_dial_calls == 0);
    // Verify the inherited mapping is now PROT_NONE (a probe write via pipe/mincore or mprotect check).
    // Calling msync or checking write via child-of-child SIGSEGV proves it is unmapped/PROT_NONE.
    pid_t probe = fork();
    assert(probe >= 0);
    if (probe == 0) {
      words[0] = 0xdeadbeefu;
      _exit(0);
    }
    int pst = 0;
    assert(waitpid(probe, &pst, 0) == probe);
    assert(WIFSIGNALED(pst));  // must fault, not mutate parent's shared backing!
    _exit(0);
  }
  int status = 0;
  assert(waitpid(pid, &status, 0) == pid);
  assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  // Parent still holds its intact mapping and pool block entry.
  assert(words[0] == 0x11223344u);
  assert(g_pool_blocks.size() == 1);
  munmap(va, kLen);
  close(backing);
  close(pipe_a[0]); close(pipe_a[1]);
  close(pipe_b[0]); close(pipe_b[1]);
  printf("gpu shared pool lifecycle ok\n");
  return 0;
}
'''
        with tempfile.TemporaryDirectory() as tmp:
            src = Path(tmp) / "pool_lifecycle.cpp"
            exe = Path(tmp) / "pool_lifecycle"
            src.write_text(source, encoding="utf-8")
            subprocess.run(
                [compiler, "-std=c++20", "-O2", f"-I{ROOT}", str(src), "-o", str(exe)],
                check=True,
            )
            res = subprocess.run([str(exe)], check=True, capture_output=True, text=True)
            self.assertIn("gpu shared pool lifecycle ok", res.stdout)

    def test_gpu_host_rejects_failed_dmabuf_dup(self):
        text = GPU_HOST.read_text(encoding="utf-8")
        on_add = extract_function(text, "static void on_pool_add_fd(")
        self.assertIn("if (duped < 0)", on_add)
        self.assertIn("h->pool_events_.push_back({false, gpa});", on_add)
        self.assertNotIn("pool_pieces_[gpa] = {-1", on_add)

    def test_gpu_link_and_contract_document_pool(self):
        link = GPU_LINK.read_text(encoding="utf-8")
        doc = GPU_DOC.read_text(encoding="utf-8")
        self.assertIn("kRgfxAccelMethodPoolTake", link)
        self.assertIn("kRgfxAccelMethodPoolGive", link)
        self.assertIn("PoolTake", doc)
        self.assertIn("PoolGive", doc)


if __name__ == "__main__":
    unittest.main()

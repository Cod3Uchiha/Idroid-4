// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of software FEAT_LRCPC2 (LDAPUR*/STLUR*) emulation in kernel/isa_compat.cpp
// and the fault-contained load-acquire / store-release helpers in kernel/entry.S:
// - Exercises isa_compat::init() with -Wl,--wrap=getauxval to verify HWCAP_ILRCPC gating
//   (including hosts that have HWCAP_LRCPC but lack HWCAP_ILRCPC, as in #3780);
// - Verifies the exact crashing instructions from #3780 (Firefox 0xd901c27f and
//   Rustudio 0xd9410008), all 12 FEAT_LRCPC2 encodings, signed imm9 bounds (-256..+255),
//   zero/sign extension for W and X targets, WZR/XZR, SP base + alignment check,
//   unaligned and cross-page accesses, unallocated encodings, and SIGSEGV fault recovery
//   on unmapped (PROT_NONE) and read-only (PROT_READ) guest pages;
// - Runs the stubs that replace FEAT_LRCPC2 and FEAT_SHA3 instructions of an image natively.
//   scripts/test-host.sh
#include <asm/hwcap.h>
#include <signal.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>

#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/isa_compat.h"
#include "../../kernel/loader.h"
#include "../../kernel/signals.h"
#include "../../kernel/trap.h"
#include "../../kernel/vm.h"

static bool g_override_hwcap = false;
static unsigned long g_fake_hwcap = 0;

extern "C" unsigned long __real_getauxval(unsigned long type);
extern "C" unsigned long __wrap_getauxval(unsigned long type) {
  if (g_override_hwcap && type == AT_HWCAP) return g_fake_hwcap;
  return __real_getauxval(type);
}

namespace idroid {

uint32_t g_log_mask = 0;

void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
}

[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  abort();
}

static bool g_room = false;  // for the stubs that replace a trapping instruction
static int g_claimed = 0;

namespace vm {
bool write_code(uint64_t addr, const void* bytes, size_t n, bool) {
  if (!g_room) return false;
  memcpy(reinterpret_cast<void*>(addr), bytes, n);
  __builtin___clear_cache(reinterpret_cast<char*>(addr), reinterpret_cast<char*>(addr + n));
  return true;
}
bool page_free_unlocked(uint64_t) { return g_room; }
bool claim_if_free(uint64_t addr, uint64_t len) {
  if (!g_room) return false;
  void* p = mmap(reinterpret_cast<void*>(addr), len, PROT_NONE,
                 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
  if (p == MAP_FAILED) return false;
  if (reinterpret_cast<uint64_t>(p) == addr) return ++g_claimed, true;
  munmap(p, len);
  return false;
}
void mark(uint64_t, uint64_t, bool) {}
}  // namespace vm

namespace loader {
void patch_pacga(uint64_t, uint32_t) {}
bool is_pacga_branch(uint64_t, uint32_t) { return false; }
}  // namespace loader

namespace trap {
bool copy_in(void* dst, uint64_t src, size_t n) {
  return vm::range_in_guest(src, n) &&
         idroid_guest_write(dst, reinterpret_cast<const void*>(src), n) == 0;
}
}  // namespace trap

}  // namespace idroid

using namespace idroid;

static int failures = 0;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

// Mirrors kernel/signals.cpp fault recovery for [idroid_guest_word_fault_lo, hi).
static void fault_handler(int sig, siginfo_t*, void* ctx) {
  auto* uc = static_cast<ucontext_t*>(ctx);
  const uint64_t pc = uc->uc_mcontext.pc;
  if ((sig == SIGSEGV || sig == SIGBUS) &&
      pc >= reinterpret_cast<uint64_t>(idroid_guest_word_fault_lo) &&
      pc < reinterpret_cast<uint64_t>(idroid_guest_word_fault_hi)) {
    uc->uc_mcontext.pc = reinterpret_cast<uint64_t>(idroid_guest_word_recover);
    return;
  }
  signal(sig, SIG_DFL);
}

static uint8_t* map_guest_region(size_t len) {
  for (uint64_t addr = 0x200000000ull; addr + len < vm::guest_hi(); addr += 0x1000000ull) {
    void* p = mmap(reinterpret_cast<void*>(addr), len, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != MAP_FAILED) return static_cast<uint8_t*>(p);
  }
  fatal("could not map guest-range test pages");
}

static constexpr uint32_t enc_rcpc2(unsigned size_bits, unsigned opc, int imm9,
                                    unsigned rn, unsigned rt) {
  return (size_bits << 30) | (0x19u << 24) | (opc << 22) |
         ((static_cast<uint32_t>(imm9) & 0x1ffu) << 12) | ((rn & 31u) << 5) | (rt & 31u);
}

static bool run_insn(uint32_t* code_slot, ucontext_t& uc, uint32_t insn) {
  *code_slot = insn;
  uc.uc_mcontext.pc = reinterpret_cast<uint64_t>(code_slot);
  return isa_compat::emulate(&uc);
}

// An image of one page of code. Each instruction under test stands before a RET; the first trap
// rewrites the page, and what is there then is called, so that the processor runs the stub.
struct Regs { uint64_t x[2]; alignas(16) uint8_t q[4][16]; };

// x0, x1 and v0-v3 from r, a call of code, and x0, x1 and v0-v3 back into r.
static void call_native(const uint32_t* code, Regs* r) {
  register uint64_t base asm("x19") = reinterpret_cast<uint64_t>(r);
  register uint64_t to asm("x20") = reinterpret_cast<uint64_t>(code);
  asm volatile(
      "ldp q0, q1, [x19, #16]\n ldp q2, q3, [x19, #48]\n ldp x0, x1, [x19]\n"
      "blr x20\n"
      "stp x0, x1, [x19]\n stp q0, q1, [x19, #16]\n stp q2, q3, [x19, #48]\n"
      : : "r"(base), "r"(to)
      : "x0", "x1", "x30", "v0", "v1", "v2", "v3", "v16", "v17", "v18", "v19", "memory", "cc");
}
static_assert(offsetof(Regs, q) == 16);

static void test_stubs(uint8_t* rw) {
  static constexpr uint32_t kRet = 0xd65f03c0u;
  // x1 the address (rw + 16), x0 the value.
  static constexpr uint32_t kInsns[] = {
      enc_rcpc2(3, 1, 8, 1, 0),    // LDAPUR   x0, [x1, #8]
      enc_rcpc2(2, 1, 3, 1, 0),    // LDAPUR   w0, [x1, #3]: not aligned
      enc_rcpc2(0, 2, -1, 1, 0),   // LDAPURSB x0, [x1, #-1]
      enc_rcpc2(1, 3, 2, 1, 0),    // LDAPURSH w0, [x1, #2]
      enc_rcpc2(3, 0, -16, 1, 0),  // STLUR    x0, [x1, #-16]
      enc_rcpc2(1, 0, 5, 1, 0),    // STLURH   w0, [x1, #5]: not aligned
      0xce020c20u,                 // EOR3 v0.16b, v1.16b, v2.16b, v3.16b
      0xce020c22u,                 // EOR3 v2.16b, v1.16b, v2.16b, v3.16b: rd is rm
      0xce000000u,                 // EOR3 v0.16b, v0.16b, v0.16b, v0.16b
      0xce220c20u,                 // BCAX v0.16b, v1.16b, v2.16b, v3.16b
      0xce628c21u,                 // RAX1 v1.2d, v1.2d, v2.2d: rd is rn
      0xce825420u,                 // XAR  v0.2d, v1.2d, v2.2d, #21
      0xce820020u,                 // XAR  v0.2d, v1.2d, v2.2d, #0
  };
  constexpr size_t kCount = sizeof kInsns / sizeof kInsns[0], kSha3From = 6;

  auto* image = map_guest_region(vm::kPage);
  if (mprotect(image, vm::kPage, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) fatal("no executable memory");
  // mach_header_64, one LC_SEGMENT_64 with one section of instructions.
  auto* h = reinterpret_cast<uint32_t*>(image);
  constexpr uint32_t kCodeAt = 0x400;
  h[0] = 0xfeedfacfu;
  h[1] = 0x0100000cu;                          // arm64
  h[3] = 6;                                    // MH_DYLIB
  h[4] = 1, h[5] = 72 + 80;                    // ncmds, sizeofcmds
  uint8_t* seg = image + 32;
  auto put32 = [](uint8_t* at, uint32_t v) { memcpy(at, &v, 4); };
  auto put64 = [](uint8_t* at, uint64_t v) { memcpy(at, &v, 8); };
  put32(seg, 0x19), put32(seg + 4, 72 + 80);
  memcpy(seg + 8, "__TEXT", 7);
  put64(seg + 24, 0), put64(seg + 32, vm::kPage), put64(seg + 48, vm::kPage);
  put32(seg + 56, 5), put32(seg + 60, 5), put32(seg + 64, 1);
  uint8_t* sect = seg + 72;
  memcpy(sect, "__text", 7), memcpy(sect + 16, "__TEXT", 7);
  put64(sect + 32, kCodeAt), put64(sect + 40, kCount * 8), put32(sect + 48, kCodeAt);
  put32(sect + 64, 0x80000400u);               // S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS

  auto* text = reinterpret_cast<uint32_t*>(image + kCodeAt);
  for (size_t i = 0; i < kCount; ++i) text[i * 2] = kInsns[i], text[i * 2 + 1] = kRet;
  __builtin___clear_cache(reinterpret_cast<char*>(text), reinterpret_cast<char*>(text + kCount * 2));

  Regs start{};
  start.x[1] = reinterpret_cast<uint64_t>(rw + 16);
  start.x[0] = 0x8899aabbccddeeffull;
  for (int k = 0; k < 4; ++k)
    for (int b = 0; b < 16; ++b) start.q[k][b] = static_cast<uint8_t>(0x35 * (b + 1) + 0x5b * (k + 1) * (b ^ 3));
  auto fill = [&] { for (int b = 0; b < 64; ++b) rw[b] = static_cast<uint8_t>(0xc3 + 7 * b); };

  // What the emulation answers, one instruction at a time; the page is no image yet.
  g_fake_hwcap = HWCAP_JSCVT | HWCAP_PACA | HWCAP_PACG | HWCAP_LRCPC;  // neither ILRCPC nor SHA3
  isa_compat::init();
  Regs want[kCount];
  uint8_t memory[kCount][64];
  bool emulated = true;
  for (size_t i = 0; i < kCount; ++i) {
    fill();
    ucontext_t uc{};
    auto& m = uc.uc_mcontext;
    m.pc = reinterpret_cast<uint64_t>(text + i * 2);
    m.regs[0] = start.x[0], m.regs[1] = start.x[1];
    auto* fp = reinterpret_cast<fpsimd_context*>(m.__reserved);
    fp->head = {FPSIMD_MAGIC, sizeof *fp};
    memcpy(fp->vregs, start.q, sizeof start.q);
    emulated &= isa_compat::emulate(&uc) && m.pc == reinterpret_cast<uint64_t>(text + i * 2 + 1);
    want[i].x[0] = m.regs[0], want[i].x[1] = m.regs[1];
    memcpy(want[i].q, fp->vregs, sizeof want[i].q);
    memcpy(memory[i], rw, sizeof memory[i]);
  }
  check(emulated, "stubs: the emulation answers every instruction first");

  auto trap_at = [&](size_t i) {
    ucontext_t uc{};
    uc.uc_mcontext.pc = reinterpret_cast<uint64_t>(text + i * 2);
    uc.uc_mcontext.regs[1] = start.x[1];
    auto* fp = reinterpret_cast<fpsimd_context*>(uc.uc_mcontext.__reserved);
    fp->head = {FPSIMD_MAGIC, sizeof *fp};
    const uint64_t before = uc.uc_mcontext.pc;
    return isa_compat::emulate(&uc) ? (uc.uc_mcontext.pc == before ? 1 : 2) : 0;  // 1: to run again
  };
  isa_compat::note_image(reinterpret_cast<uint64_t>(image), vm::kPage);
  check(trap_at(0) == 2 && text[0] == kInsns[0], "stubs: without room for them the page stays and the emulation answers");

  isa_compat::forget_all();  // (and with it that there was no room)
  isa_compat::note_image(reinterpret_cast<uint64_t>(image), vm::kPage);
  g_room = true;
  check(trap_at(0) == 1 && g_claimed == 1, "stubs: the first trap rewrites its page, to run again");
  bool all = true;
  for (size_t i = 0; i < kCount; ++i) all &= (text[i * 2] >> 26) == 5 && text[i * 2 + 1] == kRet;
  check(all, "stubs: every instruction of the page is a branch, and what lies between is as it was");
  check(trap_at(kSha3From) == 1, "stubs: a trap taken before the rewrite runs again");

  for (size_t i = 0; i < kCount; ++i) {
    fill();
    Regs got = start;
    call_native(text + i * 2, &got);
    char what[96];
    snprintf(what, sizeof what, "stubs: %08x run natively is what the emulation answers", kInsns[i]);
    check(!memcmp(got.x, want[i].x, sizeof got.x) && !memcmp(got.q, want[i].q, sizeof got.q) &&
              !memcmp(rw, memory[i], sizeof memory[i]),
          what);
  }

  // mach_vm_remap's copy, 256 MB away: its branches would miss the stubs.
  uint8_t* copy = nullptr;
  for (uint64_t at = reinterpret_cast<uint64_t>(image) + (256ull << 20); !copy; at += 0x1000000ull) {
    void* p = mmap(reinterpret_cast<void*>(at), vm::kPage, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p == reinterpret_cast<void*>(at)) copy = static_cast<uint8_t*>(p);
    else if (p != MAP_FAILED) munmap(p, vm::kPage);
  }
  memcpy(copy, image, vm::kPage);
  isa_compat::note_copy(reinterpret_cast<uint64_t>(image), reinterpret_cast<uint64_t>(copy), vm::kPage);
  auto* copied = reinterpret_cast<uint32_t*>(copy + kCodeAt);
  all = true;
  for (size_t i = 0; i < kCount; ++i) all &= copied[i * 2] == kInsns[i];
  check(all, "stubs: a copy of the image has the instructions themselves again");

  g_room = false;
  isa_compat::forget_all();
  munmap(copy, vm::kPage);
  munmap(image, vm::kPage);
}

int main() {
  struct sigaction sa{};
  sa.sa_sigaction = fault_handler;
  sa.sa_flags = SA_SIGINFO | SA_NODEFER;
  sigemptyset(&sa.sa_mask);
  if (sigaction(SIGSEGV, &sa, nullptr) != 0 || sigaction(SIGBUS, &sa, nullptr) != 0)
    fatal("sigaction failed");

  // Layout (4 x 16 KiB guest pages = 64 KiB):
  //   page 0: code slot + RW data
  //   page 1: RW data (adjacent to page 0 for cross-page unaligned tests)
  //   page 2: PROT_READ (read-only)
  //   page 3: PROT_NONE (unmapped)
  const size_t kPage = vm::kPage;
  uint8_t* base = map_guest_region(4 * kPage);
  uint32_t* code = reinterpret_cast<uint32_t*>(base);
  uint8_t* rw = base + 0x1000;
  uint8_t* ro = base + 2 * kPage;
  uint8_t* none = base + 3 * kPage;

  const uint64_t ro_pattern = 0x1122334455667788ull;
  memcpy(ro, &ro_pattern, sizeof ro_pattern);
  if (mprotect(ro, kPage, PROT_READ) != 0) fatal("mprotect PROT_READ failed");
  if (mprotect(none, kPage, PROT_NONE) != 0) fatal("mprotect PROT_NONE failed");

  constexpr unsigned long kAllHwcap =
      HWCAP_JSCVT | HWCAP_PACA | HWCAP_PACG | HWCAP_LRCPC | HWCAP_ILRCPC | HWCAP_SHA3;

  // 1. When host advertises HWCAP_ILRCPC, software RCpc2 emulation stays disabled.
  g_override_hwcap = true;
  g_fake_hwcap = kAllHwcap;
  isa_compat::init();
  {
    ucontext_t uc{};
    uc.uc_mcontext.regs[0] = reinterpret_cast<uint64_t>(rw);
    uc.uc_mcontext.regs[19] = reinterpret_cast<uint64_t>(rw + 4);
    check(!run_insn(code, uc, 0xd901c27fu), "STLUR not emulated when HWCAP_ILRCPC is present");
    check(!run_insn(code, uc, 0xd9410008u), "LDAPUR not emulated when HWCAP_ILRCPC is present");
  }

  // 2. Host with HWCAP_LRCPC but WITHOUT HWCAP_ILRCPC (exact #3780 Exynos 1380 config).
  g_fake_hwcap = kAllHwcap & ~HWCAP_ILRCPC;
  isa_compat::init();

  // Exact #3780 Firefox crash: 0xd901c27f = stlur xzr, [x19, #28].
  {
    memset(rw, 0xaa, 64);
    ucontext_t uc{};
    uc.uc_mcontext.regs[19] = reinterpret_cast<uint64_t>(rw + 4);  // +4 + 28 = +32 (aligned)
    const uint64_t pc0 = reinterpret_cast<uint64_t>(code);
    bool ok = run_insn(code, uc, 0xd901c27fu);
    uint64_t written = 0xdeadbeefull;
    memcpy(&written, rw + 32, 8);
    check(ok && uc.uc_mcontext.pc == pc0 + 4 && written == 0 && rw[31] == 0xaa && rw[40] == 0xaa,
          "Firefox #3780 stlur xzr, [x19, #28] stores zero without clobbering neighbors");
  }

  // Exact #3780 Rustudio crash: 0xd9410008 = ldapur x8, [x0, #16].
  {
    const uint64_t expect = 0xfedcba9876543210ull;
    memcpy(rw + 16, &expect, 8);
    ucontext_t uc{};
    uc.uc_mcontext.regs[0] = reinterpret_cast<uint64_t>(rw);
    uc.uc_mcontext.regs[8] = 0x1234ull;
    const uint64_t pc0 = reinterpret_cast<uint64_t>(code);
    bool ok = run_insn(code, uc, 0xd9410008u);
    check(ok && uc.uc_mcontext.pc == pc0 + 4 && uc.uc_mcontext.regs[8] == expect,
          "Rustudio #3780 ldapur x8, [x0, #16] loads 64-bit value");
  }

  // 3. All 12 FEAT_LRCPC2 instructions, including extreme signed imm9 (-256 and +255)
  //    and W-register upper-32 zeroing vs X-register 64-bit sign extension.
  {
    uint8_t* mid = rw + 512;
    memset(mid - 300, 0x55, 600);
    ucontext_t uc{};
    uc.uc_mcontext.regs[2] = reinterpret_cast<uint64_t>(mid);

    // STLURB w1, [x2, #-256]
    uc.uc_mcontext.regs[1] = 0xdeadbeef000000feull;
    check(run_insn(code, uc, enc_rcpc2(0, 0, -256, 2, 1)) && mid[-256] == 0xfe &&
              mid[-257] == 0x55 && mid[-255] == 0x55,
          "STLURB stores single byte at imm9=-256");

    // LDAPURB w3, [x2, #+255] (zero-extends byte and clears upper 32 bits)
    mid[255] = 0xfe;
    uc.uc_mcontext.regs[3] = 0xffffffffffffffffull;
    check(run_insn(code, uc, enc_rcpc2(0, 1, 255, 2, 3)) && uc.uc_mcontext.regs[3] == 0xfeull,
          "LDAPURB zero-extends 0xfe at imm9=+255");

    // LDAPURSB x5, [x2, #-1] (sign-extends to 64 bits) and positive byte
    mid[-1] = 0x80;
    check(run_insn(code, uc, enc_rcpc2(0, 2, -1, 2, 5)) &&
              uc.uc_mcontext.regs[5] == 0xffffffffffffff80ull,
          "LDAPURSB Xt sign-extends negative byte to 64 bits");
    mid[-1] = 0x7f;
    check(run_insn(code, uc, enc_rcpc2(0, 2, -1, 2, 5)) && uc.uc_mcontext.regs[5] == 0x7full,
          "LDAPURSB Xt keeps positive byte positive");

    // LDAPURSB w7, [x2, #0] (sign-extends to 32 bits, zero-extends to 64 bits)
    mid[0] = 0x80;
    uc.uc_mcontext.regs[7] = 0xaaaaaaaaaaaaaaaaull;
    check(run_insn(code, uc, enc_rcpc2(0, 3, 0, 2, 7)) &&
              uc.uc_mcontext.regs[7] == 0x00000000ffffff80ull,
          "LDAPURSB Wt sign-extends to 32 bits and zeros upper 32 bits");

    // STLURH w9, [x2, #12] and LDAPURH w11, [x2, #12]
    uc.uc_mcontext.regs[9] = 0x1234567800008001ull;
    check(run_insn(code, uc, enc_rcpc2(1, 0, 12, 2, 9)), "STLURH stores 16-bit halfword");
    uc.uc_mcontext.regs[11] = 0xffffffffffffffffull;
    check(run_insn(code, uc, enc_rcpc2(1, 1, 12, 2, 11)) && uc.uc_mcontext.regs[11] == 0x8001ull,
          "LDAPURH zero-extends 16-bit halfword");

    // LDAPURSH x13, [x2, #12] and LDAPURSH w15, [x2, #12]
    check(run_insn(code, uc, enc_rcpc2(1, 2, 12, 2, 13)) &&
              uc.uc_mcontext.regs[13] == 0xffffffffffff8001ull,
          "LDAPURSH Xt sign-extends 16-bit halfword to 64 bits");
    uc.uc_mcontext.regs[15] = 0xbbbbbbbbbbbbbbbbull;
    check(run_insn(code, uc, enc_rcpc2(1, 3, 12, 2, 15)) &&
              uc.uc_mcontext.regs[15] == 0x00000000ffff8001ull,
          "LDAPURSH Wt sign-extends to 32 bits and zeros upper 32 bits");

    // STLUR w17, [x2, #-4], LDAPUR w19, [x2, #-4], LDAPURSW x21, [x2, #-4]
    uc.uc_mcontext.regs[17] = 0x9999999980000001ull;
    check(run_insn(code, uc, enc_rcpc2(2, 0, -4, 2, 17)), "STLUR Wt stores 32-bit word");
    uc.uc_mcontext.regs[19] = 0xffffffffffffffffull;
    check(run_insn(code, uc, enc_rcpc2(2, 1, -4, 2, 19)) &&
              uc.uc_mcontext.regs[19] == 0x0000000080000001ull,
          "LDAPUR Wt zero-extends 32-bit word");
    check(run_insn(code, uc, enc_rcpc2(2, 2, -4, 2, 21)) &&
              uc.uc_mcontext.regs[21] == 0xffffffff80000001ull,
          "LDAPURSW Xt sign-extends 32-bit word to 64 bits");

    // STLUR x23, [x2, #24] and LDAPUR x24, [x2, #24]
    uc.uc_mcontext.regs[23] = 0x0123456789abcdefull;
    check(run_insn(code, uc, enc_rcpc2(3, 0, 24, 2, 23)), "STLUR Xt stores 64-bit doubleword");
    check(run_insn(code, uc, enc_rcpc2(3, 1, 24, 2, 24)) &&
              uc.uc_mcontext.regs[24] == 0x0123456789abcdefull,
          "LDAPUR Xt loads 64-bit doubleword");

    // Rt == 31 (XZR) on load succeeds and leaves SP untouched.
    uc.uc_mcontext.sp = reinterpret_cast<uint64_t>(mid);
    const uint64_t saved_sp = uc.uc_mcontext.sp;
    const uint64_t pc0 = reinterpret_cast<uint64_t>(code);
    check(run_insn(code, uc, enc_rcpc2(3, 1, 24, 2, 31)) &&
              uc.uc_mcontext.pc == pc0 + 4 && uc.uc_mcontext.sp == saved_sp,
          "LDAPUR XZR discards result without touching SP");
  }

  // 4. SP base register (Rn == 31): aligned SP works, misaligned SP fails CheckSPAlignment.
  {
    uint8_t* sp_base = rw + 1024;  // 16-byte aligned
    ucontext_t uc{};
    uc.uc_mcontext.sp = reinterpret_cast<uint64_t>(sp_base);
    uc.uc_mcontext.regs[1] = 0x0f1e2d3c4b5a6978ull;
    check(run_insn(code, uc, enc_rcpc2(3, 0, -16, 31, 1)), "STLUR with 16-byte aligned SP succeeds");
    check(run_insn(code, uc, enc_rcpc2(3, 1, -16, 31, 4)) &&
              uc.uc_mcontext.regs[4] == 0x0f1e2d3c4b5a6978ull,
          "LDAPUR with 16-byte aligned SP loads stored value");

    uc.uc_mcontext.sp = reinterpret_cast<uint64_t>(sp_base + 8);  // misaligned SP
    const uint64_t pc0 = reinterpret_cast<uint64_t>(code);
    check(!run_insn(code, uc, enc_rcpc2(3, 1, 0, 31, 4)) && uc.uc_mcontext.pc == pc0,
          "LDAPUR with misaligned SP fails CheckSPAlignment");
  }

  // 5. Unaligned accesses (2, 4, 8 bytes) and cross-page boundary between RW pages 0 and 1.
  {
    uint8_t* u = rw + 1200;
    memset(u, 0, 32);
    ucontext_t uc{};
    uc.uc_mcontext.regs[0] = reinterpret_cast<uint64_t>(u);
    uc.uc_mcontext.regs[1] = 0xabcdull;
    check(run_insn(code, uc, enc_rcpc2(1, 0, 1, 0, 1)) &&
              run_insn(code, uc, enc_rcpc2(1, 1, 1, 0, 2)) && uc.uc_mcontext.regs[2] == 0xabcdull,
          "unaligned 16-bit STLURH/LDAPURH round-trips");

    uc.uc_mcontext.regs[1] = 0x89abcdefull;
    check(run_insn(code, uc, enc_rcpc2(2, 0, 3, 0, 1)) &&
              run_insn(code, uc, enc_rcpc2(2, 1, 3, 0, 2)) &&
              uc.uc_mcontext.regs[2] == 0x89abcdefull,
          "unaligned 32-bit STLUR/LDAPUR round-trips");

    uc.uc_mcontext.regs[1] = 0x1122334455667788ull;
    check(run_insn(code, uc, enc_rcpc2(3, 0, 5, 0, 1)) &&
              run_insn(code, uc, enc_rcpc2(3, 1, 5, 0, 2)) &&
              uc.uc_mcontext.regs[2] == 0x1122334455667788ull,
          "unaligned 64-bit STLUR/LDAPUR round-trips");

    // Straddle the page 0 / page 1 boundary: 3 bytes on page 0, 5 bytes on page 1.
    uint8_t* boundary = base + kPage;
    uc.uc_mcontext.regs[0] = reinterpret_cast<uint64_t>(boundary);
    uc.uc_mcontext.regs[1] = 0xa1b2c3d4e5f60718ull;
    check(run_insn(code, uc, enc_rcpc2(3, 0, -3, 0, 1)) &&
              run_insn(code, uc, enc_rcpc2(3, 1, -3, 0, 2)) &&
              uc.uc_mcontext.regs[2] == 0xa1b2c3d4e5f60718ull,
          "cross-page unaligned 64-bit STLUR/LDAPUR round-trips");
  }

  // 6. Fault containment via real entry.S SIGSEGV recovery and guest range validation.
  {
    ucontext_t uc{};
    const uint64_t pc0 = reinterpret_cast<uint64_t>(code);

    // PROT_READ allows LDAPUR, rejects STLUR without crashing or modifying data.
    uc.uc_mcontext.regs[0] = reinterpret_cast<uint64_t>(ro);
    uc.uc_mcontext.regs[1] = 0xdeadbeefull;
    check(run_insn(code, uc, enc_rcpc2(3, 1, 0, 0, 2)) && uc.uc_mcontext.regs[2] == ro_pattern,
          "LDAPUR reads PROT_READ guest page");
    check(!run_insn(code, uc, enc_rcpc2(3, 0, 0, 0, 1)) && uc.uc_mcontext.pc == pc0,
          "STLUR to PROT_READ guest page fails cleanly via fault recovery");
    uint64_t ro_after = 0;
    memcpy(&ro_after, ro, 8);
    check(ro_after == ro_pattern, "PROT_READ page untouched after failed STLUR");

    // PROT_NONE rejects both LDAPUR and STLUR cleanly.
    uc.uc_mcontext.regs[0] = reinterpret_cast<uint64_t>(none);
    uc.uc_mcontext.regs[2] = 0x7777ull;
    check(!run_insn(code, uc, enc_rcpc2(3, 1, 0, 0, 2)) &&
              uc.uc_mcontext.pc == pc0 && uc.uc_mcontext.regs[2] == 0x7777ull,
          "LDAPUR from PROT_NONE guest page fails cleanly without clobbering Rt");
    check(!run_insn(code, uc, enc_rcpc2(3, 0, 0, 0, 1)) && uc.uc_mcontext.pc == pc0,
          "STLUR to PROT_NONE guest page fails cleanly");

    // Cross-page unaligned access straddling RW (page 1) into PROT_READ (page 2) / PROT_NONE.
    uc.uc_mcontext.regs[0] = reinterpret_cast<uint64_t>(ro);
    check(!run_insn(code, uc, enc_rcpc2(3, 0, -2, 0, 1)) && uc.uc_mcontext.pc == pc0,
          "cross-page STLUR into PROT_READ fails cleanly");
    uc.uc_mcontext.regs[0] = reinterpret_cast<uint64_t>(none);
    check(!run_insn(code, uc, enc_rcpc2(3, 1, -2, 0, 2)) && uc.uc_mcontext.pc == pc0,
          "cross-page LDAPUR into PROT_NONE fails cleanly");

    // Address outside guest range (NULL + 16).
    uc.uc_mcontext.regs[0] = 0;
    check(!run_insn(code, uc, enc_rcpc2(3, 1, 16, 0, 2)) && uc.uc_mcontext.pc == pc0,
          "LDAPUR outside guest range returns false");
    check(!run_insn(code, uc, enc_rcpc2(3, 0, 16, 0, 1)) && uc.uc_mcontext.pc == pc0,
          "STLUR outside guest range returns false");
  }

  // 7. Unallocated FEAT_LRCPC2 slots and non-RCpc2 encodings are rejected.
  {
    ucontext_t uc{};
    uc.uc_mcontext.regs[0] = reinterpret_cast<uint64_t>(rw);
    const uint64_t pc0 = reinterpret_cast<uint64_t>(code);
    check(!run_insn(code, uc, 0x99c00000u) && uc.uc_mcontext.pc == pc0,
          "unallocated size=10 opc=11 rejected");
    check(!run_insn(code, uc, 0xd9800000u) && uc.uc_mcontext.pc == pc0,
          "unallocated size=11 opc=10 rejected");
    check(!run_insn(code, uc, 0xd9c00000u) && uc.uc_mcontext.pc == pc0,
          "unallocated size=11 opc=11 rejected");
    check(!run_insn(code, uc, 0xd9200000u) && uc.uc_mcontext.pc == pc0,
          "non-RCpc2 bit21=1 rejected");
    check(!run_insn(code, uc, 0xd9000400u) && uc.uc_mcontext.pc == pc0,
          "non-RCpc2 bits[11:10]!=0 rejected");

    // Inaccessible guest PC returns false cleanly instead of faulting inside emulate().
    uc.uc_mcontext.pc = reinterpret_cast<uint64_t>(none);
    check(!isa_compat::emulate(&uc) && uc.uc_mcontext.pc == reinterpret_cast<uint64_t>(none),
          "emulate with PROT_NONE pc returns false cleanly");
  }

  test_stubs(rw);

  munmap(base, 4 * kPage);
  if (failures) {
    fprintf(stderr, "rcpc2test: %d failure(s)\n", failures);
    return 1;
  }
  printf("rcpc2test: all passed\n");
  return 0;
}

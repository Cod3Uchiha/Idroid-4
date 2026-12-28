// SPDX-License-Identifier: GPL-3.0-or-later

#include "isa_compat.h"

#include <cfenv>
#include <cmath>
#include <cstdint>
#include <cstring>

#include "trap.h"

namespace idroid::isa_compat {
namespace {

// FJCVTZS truncates toward zero modulo 2^32. The Z flag records whether the
// signed conversion was exact, with negative zero treated as inexact.
bool jscvt(GuestRegisters& m, uint32_t insn) {
  if (m.fpcr & 3) return false;  // Alternate FP modes (AH/FIZ).
  const uint64_t bits = m.vregs[(insn >> 5) & 31];
  const unsigned exponent = (bits >> 52) & 0x7ff;
  const uint64_t fraction = bits & ((1ull << 52) - 1);
  const bool negative = bits >> 63;
  constexpr uint32_t kInvalid = 1u, kInexact = 1u << 4, kInputDenormal = 1u << 7;
  uint32_t result = 0, exception = 0;
  bool exact = bits == 0;

  if (exponent == 0x7ff) {
    exception = kInvalid;
  } else if (exponent < 1023) {
    if (exponent || fraction)
      exception = exponent == 0 && (m.fpcr & (1u << 24)) ? kInputDenormal : kInexact;
  } else {
    const unsigned shift = exponent - 1023;
    const uint64_t significand = (1ull << 52) | fraction;
    uint64_t magnitude = 0;
    bool integral = true;
    if (shift < 52) {
      const unsigned right = 52 - shift;
      magnitude = significand >> right;
      integral = (significand & ((1ull << right) - 1)) == 0;
    } else if (shift < 84) {
      magnitude = significand << (shift - 52);
    }
    result = static_cast<uint32_t>(negative ? 0 - magnitude : magnitude);
    const bool in_range = shift <= 31 && magnitude <= (negative ? 0x80000000ull : 0x7fffffffull);
    exception = !in_range ? kInvalid : !integral ? kInexact : 0;
    exact = exception == 0;
  }
  if (m.fpcr & (exception << 8)) return false;  // Trapping FP exceptions.
  m.fpsr |= exception;
  if ((insn & 31) != 31) m.regs[insn & 31] = result;
  m.pstate = (m.pstate & ~0xf0000000ull) | (exact ? 1ull << 30 : 0);
  m.pc += 4;
  return true;
}

// FRINT{32,64}{Z,X} (FEAT_FRINTTS), scalar: round to an integral value that fits a 32- or 64-bit
// integer, toward zero (Z) or as FPCR says (X); NaN, infinities and what does not fit give the most
// negative such integer and Invalid. JavaScriptCore's JIT emits them where the CPU is Apple's.
bool frintts(GuestRegisters& m, uint32_t insn) {
  if (m.fpcr & 3) return false;  // Alternate FP modes (AH/FIZ).
  const bool dbl = insn & (1u << 22), x = insn & (1u << 15), wide = insn & (1u << 16);
  const unsigned rn = (insn >> 5) & 31, rd = insn & 31;
  double v;
  if (dbl) memcpy(&v, &m.vregs[rn], 8);
  else { float f; memcpy(&f, &m.vregs[rn], 4); v = f; }
  double r;
  if (!x) {
    r = std::trunc(v);
  } else {
    static constexpr int kModes[] = {FE_TONEAREST, FE_UPWARD, FE_DOWNWARD, FE_TOWARDZERO};
    const int saved = fegetround();
    fesetround(kModes[(m.fpcr >> 22) & 3]);
    r = std::nearbyint(v);
    fesetround(saved);
  }
  const double limit = wide ? 0x1p63 : 0x1p31;
  uint32_t exception = 0;
  if (std::isnan(v) || r < -limit || r >= limit) r = -limit, exception = 1;  // Invalid
  else if (r != v) exception = 1u << 4;                                      // Inexact
  if (m.fpcr & (exception << 8)) return false;  // Trapping FP exceptions.
  m.fpsr |= exception;
  m.vregs[rd] = 0;
  if (dbl) memcpy(&m.vregs[rd], &r, 8);
  else { const float f = static_cast<float>(r); memcpy(&m.vregs[rd], &f, 4); }
  m.pc += 4;
  return true;
}

}  // namespace

bool emulate(ThreadHost*, GuestContext* uc) {
  auto& m = uc->uc_mcontext;
  uint32_t insn;
  if (!trap::copy_in(&insn, m.pc, sizeof insn)) return false;
  if ((insn & 0xffbe7c00u) == 0x1e284000u) return frintts(m, insn);  // FRINT{32,64}{Z,X} Sd/Dd
  if ((insn & 0xfffffc00u) == 0x1e7e0000u) return jscvt(m, insn);
  return false;
}

}  // namespace idroid::isa_compat

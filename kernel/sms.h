// SPDX-License-Identifier: GPL-3.0-or-later

// Kernel-authenticated bidirectional SMS bridge between Android (GuestSms.java) and iOS's
// Messages app (guest/sms/Sms.m). Android connects over a private Unix socket (--sms-socket,
// checked with SO_PEERCRED), while guest access goes through net.idroid.sms.* sysctls gated
// strictly to the Apple platform binary com.apple.MobileSMS.
#pragma once
#include <atomic>
#include <cstdint>

namespace idroid::sms {

inline constexpr uint32_t kMagic = 0x4d534449;  // 'IDSM'

inline constexpr uint32_t kFlagSendEnabled = 1u << 0;
inline constexpr uint32_t kFlagRecvEnabled = 1u << 1;

// Wire ops over --sms-socket (little-endian Header + optional UTF-8 payload a then b).
inline constexpr uint32_t kOpFlags = 1;     // host -> ikernel: id = flags bitmask
inline constexpr uint32_t kOpOutbound = 2;  // ikernel -> host: id = seq, a = recipient, b = body
inline constexpr uint32_t kOpStatus = 3;    // host -> ikernel: id = seq, value = status code
inline constexpr uint32_t kOpInbound = 4;   // host -> ikernel: id = seq, value = date_ms, a = sender, b = body

inline constexpr uint32_t kStatusNone = 0;
inline constexpr uint32_t kStatusDispatched = 1;
inline constexpr uint32_t kStatusSent = 2;
inline constexpr uint32_t kStatusFailed = 3;

inline constexpr uint16_t kMaxAddress = 64;
inline constexpr uint16_t kMaxBody = 2048;
inline constexpr uint32_t kOutboundCap = 8;
inline constexpr uint32_t kInboundCap = 16;
inline constexpr uint32_t kStatusCap = 16;

struct FrameHeader {
  uint32_t magic;   // kMagic
  uint32_t op;      // kOp*
  uint64_t id;      // sequence id or flags bitmask
  int64_t value;    // status code (kOpStatus) or Unix epoch ms (kOpInbound)
  uint16_t a_len;   // recipient / sender UTF-8 byte length
  uint16_t b_len;   // body UTF-8 byte length
  uint32_t reserved;
};
static_assert(sizeof(FrameHeader) == 32);

struct Outbound {
  uint64_t id;
  uint16_t recipient_len;
  uint16_t body_len;
  char recipient[kMaxAddress];
  char body[kMaxBody];
};

struct Inbound {
  uint64_t seq;
  int64_t date_ms;
  uint16_t sender_len;
  uint16_t body_len;
  char sender[kMaxAddress];
  char body[kMaxBody];
};

// Allocates shared arena state once before the first fork.
void init();

// Host socket state (called by hostlink's sms_main).
void set_host_connected(bool connected);
bool host_connected();
void set_flags(uint32_t flags);
uint32_t flags();

// Outbound queue (called by MobileSMS sysctl and drained by hostlink's sms_main).
std::atomic<uint32_t>* outbound_generation();
bool enqueue_outbound(const char* recipient, uint16_t recipient_len,
                      const char* body, uint16_t body_len, uint64_t* out_id);
bool pop_outbound(uint64_t* last_sent_id, Outbound* out);

// Outbound status updates (called by hostlink's sms_main, waited on by MobileSMS sysctl).
void report_status(uint64_t id, uint32_t code);
bool wait_status(uint64_t id, uint32_t seen, int timeout_ms, uint32_t* out_status);

// Inbound queue (called by hostlink's sms_main, waited on by MobileSMS sysctl).
void push_inbound(int64_t date_ms, const char* sender, uint16_t sender_len,
                  const char* body, uint16_t body_len);
bool wait_inbound(uint64_t seen_seq, int timeout_ms, Inbound* out);

// Wakes outbound watchers (for shutdown).
void wake_outbound_watchers();

}  // namespace idroid::sms

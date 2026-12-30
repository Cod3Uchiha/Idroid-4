// SPDX-License-Identifier: GPL-3.0-or-later

#include "sms.h"

#include <atomic>
#include <cstring>
#include <ctime>
#include <new>

#include "shm.h"

namespace idroid::sms {
namespace {

struct StatusSlot {
  uint64_t id;
  uint32_t status;
};

struct Shared {
  shm::Lock lock;
  std::atomic<uint32_t> flags{0};
  std::atomic<bool> host_connected{false};
  std::atomic<uint32_t> outbound_gen{0};
  std::atomic<uint32_t> status_gen{0};
  std::atomic<uint32_t> inbound_gen{0};

  uint64_t next_out_id{1};
  uint64_t out_head{0};
  Outbound outbound[kOutboundCap]{};

  StatusSlot statuses[kStatusCap]{};
  uint32_t status_head{0};

  uint64_t next_in_seq{1};
  uint64_t in_head{0};
  Inbound inbound[kInboundCap]{};
};

Shared* g_shared = nullptr;

int64_t boottime_ns() {
  timespec ts{};
  clock_gettime(CLOCK_BOOTTIME, &ts);
  return int64_t{ts.tv_sec} * 1000000000 + ts.tv_nsec;
}

bool valid_text(const char* s, uint16_t len, uint16_t max_len) {
  if (len == 0 || len > max_len || !s) return false;
  return memchr(s, 0, len) == nullptr;
}

bool find_status_locked(uint64_t id, uint32_t* out) {
  for (uint32_t i = 0; i < kStatusCap; ++i) {
    if (g_shared->statuses[i].id == id) {
      *out = g_shared->statuses[i].status;
      return true;
    }
  }
  return false;
}

}  // namespace

void init() { g_shared = new (shm::alloc(sizeof(Shared))) Shared(); }

void set_host_connected(bool connected) {
  if (!g_shared) return;
  g_shared->host_connected.store(connected, std::memory_order_release);
  if (!connected) {
    g_shared->flags.store(0, std::memory_order_release);
    shm::Hold hold(g_shared->lock);
    // Fail any waiting outbound status callers promptly if Android disconnects.
    for (uint32_t i = 0; i < kOutboundCap; ++i) {
      uint64_t id = g_shared->outbound[i].id;
      if (id == 0) continue;
      uint32_t st = kStatusNone;
      if (find_status_locked(id, &st) && st >= kStatusDispatched) continue;
      g_shared->statuses[g_shared->status_head % kStatusCap] = {id, kStatusFailed};
      g_shared->status_head++;
    }
    g_shared->status_gen.fetch_add(1, std::memory_order_release);
    shm::futex_wake_all(&g_shared->status_gen);
  }
}

bool host_connected() {
  return g_shared && g_shared->host_connected.load(std::memory_order_acquire);
}

void set_flags(uint32_t f) {
  if (!g_shared) return;
  g_shared->flags.store(f & (kFlagSendEnabled | kFlagRecvEnabled), std::memory_order_release);
}

uint32_t flags() {
  if (!g_shared || !host_connected()) return 0;
  return g_shared->flags.load(std::memory_order_acquire);
}

std::atomic<uint32_t>* outbound_generation() {
  return g_shared ? &g_shared->outbound_gen : nullptr;
}

bool enqueue_outbound(const char* recipient, uint16_t recipient_len,
                      const char* body, uint16_t body_len, uint64_t* out_id) {
  if (!g_shared || !out_id) return false;
  if (!host_connected() || !(flags() & kFlagSendEnabled)) return false;
  if (!valid_text(recipient, recipient_len, kMaxAddress)) return false;
  if (!valid_text(body, body_len, kMaxBody)) return false;
  uint64_t id;
  {
    shm::Hold hold(g_shared->lock);
    id = g_shared->next_out_id++;
    Outbound& slot = g_shared->outbound[g_shared->out_head % kOutboundCap];
    slot.id = id;
    slot.recipient_len = recipient_len;
    slot.body_len = body_len;
    memcpy(slot.recipient, recipient, recipient_len);
    slot.recipient[recipient_len < kMaxAddress ? recipient_len : kMaxAddress - 1] = '\0';
    memcpy(slot.body, body, body_len);
    slot.body[body_len < kMaxBody ? body_len : kMaxBody - 1] = '\0';
    g_shared->out_head++;
    g_shared->outbound_gen.fetch_add(1, std::memory_order_release);
  }
  shm::futex_wake_all(&g_shared->outbound_gen);
  *out_id = id;
  return true;
}

bool pop_outbound(uint64_t* last_sent_id, Outbound* out) {
  if (!g_shared || !last_sent_id || !out) return false;
  shm::Hold hold(g_shared->lock);
  uint64_t best_id = 0;
  const Outbound* best = nullptr;
  for (uint32_t i = 0; i < kOutboundCap; ++i) {
    const Outbound& slot = g_shared->outbound[i];
    if (slot.id > *last_sent_id && (best_id == 0 || slot.id < best_id)) {
      best_id = slot.id;
      best = &slot;
    }
  }
  if (!best) return false;
  *out = *best;
  *last_sent_id = best_id;
  return true;
}

void report_status(uint64_t id, uint32_t code) {
  if (!g_shared || id == 0) return;
  if (code != kStatusDispatched && code != kStatusSent && code != kStatusFailed) return;
  {
    shm::Hold hold(g_shared->lock);
    bool updated = false;
    for (uint32_t i = 0; i < kStatusCap; ++i) {
      if (g_shared->statuses[i].id == id) {
        if (code >= g_shared->statuses[i].status) g_shared->statuses[i].status = code;
        updated = true;
        break;
      }
    }
    if (!updated) {
      g_shared->statuses[g_shared->status_head % kStatusCap] = {id, code};
      g_shared->status_head++;
    }
    g_shared->status_gen.fetch_add(1, std::memory_order_release);
  }
  shm::futex_wake_all(&g_shared->status_gen);
}

bool wait_status(uint64_t id, uint32_t seen, int timeout_ms, uint32_t* out_status) {
  if (!g_shared || id == 0 || !out_status) return false;
  const int64_t deadline = boottime_ns() + int64_t{timeout_ms} * 1000000;
  for (;;) {
    const uint32_t gen = g_shared->status_gen.load(std::memory_order_acquire);
    {
      shm::Hold hold(g_shared->lock);
      uint32_t cur = kStatusNone;
      if (find_status_locked(id, &cur) && cur > seen) {
        *out_status = cur;
        return true;
      }
    }
    const int64_t left = deadline - boottime_ns();
    bool interrupted = false;
    if (left <= 0 || !shm::wait(&g_shared->status_gen, gen, left, &interrupted) || interrupted)
      return false;
  }
}

void push_inbound(int64_t date_ms, const char* sender, uint16_t sender_len,
                  const char* body, uint16_t body_len) {
  if (!g_shared) return;
  if (!valid_text(sender, sender_len, kMaxAddress)) return;
  if (!valid_text(body, body_len, kMaxBody)) return;
  {
    shm::Hold hold(g_shared->lock);
    Inbound& slot = g_shared->inbound[g_shared->in_head % kInboundCap];
    slot.seq = g_shared->next_in_seq++;
    slot.date_ms = date_ms;
    slot.sender_len = sender_len;
    slot.body_len = body_len;
    memcpy(slot.sender, sender, sender_len);
    memcpy(slot.body, body, body_len);
    g_shared->in_head++;
    g_shared->inbound_gen.fetch_add(1, std::memory_order_release);
  }
  shm::futex_wake_all(&g_shared->inbound_gen);
}

bool wait_inbound(uint64_t seen_seq, int timeout_ms, Inbound* out) {
  if (!g_shared || !out) return false;
  const int64_t deadline = boottime_ns() + int64_t{timeout_ms} * 1000000;
  for (;;) {
    const uint32_t gen = g_shared->inbound_gen.load(std::memory_order_acquire);
    {
      shm::Hold hold(g_shared->lock);
      uint64_t best_seq = 0;
      const Inbound* best = nullptr;
      for (uint32_t i = 0; i < kInboundCap; ++i) {
        const Inbound& slot = g_shared->inbound[i];
        if (slot.seq > seen_seq && (best_seq == 0 || slot.seq < best_seq)) {
          best_seq = slot.seq;
          best = &slot;
        }
      }
      if (best) {
        *out = *best;
        return true;
      }
    }
    const int64_t left = deadline - boottime_ns();
    bool interrupted = false;
    if (left <= 0 || !shm::wait(&g_shared->inbound_gen, gen, left, &interrupted) || interrupted)
      return false;
  }
}

void wake_outbound_watchers() {
  if (!g_shared) return;
  g_shared->outbound_gen.fetch_add(1, std::memory_order_release);
  shm::futex_wake_all(&g_shared->outbound_gen);
}

}  // namespace idroid::sms

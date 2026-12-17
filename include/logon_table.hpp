#pragma once

#include "hash.hpp"
#include "types.hpp"
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>

namespace hb {

struct LogonSession {
    uint64_t logon_id;
    uint64_t entity_hash;
    uint64_t start_ts_100ns;
    uint64_t last_ts_100ns;
    uint64_t duration_100ns;
    uint8_t logon_type;
    uint8_t privileged;
    uint8_t ntlm_checked;
    uint8_t state;
};

struct LogonUpdateResult {
    bool is_new_session;
    bool is_duplicate_noise;
    bool session_closed;
    uint64_t duration_100ns;
};

class LogonSessionTable {
public:
    static constexpr std::size_t kCapacity = 16384;
    static constexpr uint64_t kTtl100ns = 12ULL * 3600ULL * 10000000ULL;
    static constexpr std::size_t kMaxProbe = 32;

    LogonSessionTable()
        : table_(std::make_unique<std::array<LogonSession, kCapacity>>()) {
        table_->fill(LogonSession{});
    }

    LogonUpdateResult process(const NormalizedEvent& ev) noexcept {
        LogonUpdateResult res{};
        if (ev.logon_id == 0) {
            return res;
        }

        const uint16_t eid = ev.event_id;
        if (eid != 4624 && eid != 4634 && eid != 4647 && eid != 4672 && eid != 4776) {
            return res;
        }

        const std::size_t start_idx = static_cast<std::size_t>(mix64(ev.logon_id)) & (kCapacity - 1);
        std::size_t first_free = kCapacity;
        std::size_t oldest_idx = start_idx;
        uint64_t oldest_ts = UINT64_MAX;

        for (std::size_t i = 0; i < kMaxProbe; ++i) {
            const std::size_t idx = (start_idx + i) & (kCapacity - 1);
            LogonSession& slot = (*table_)[idx];

            if (slot.state == 0) {
                if (first_free == kCapacity) {
                    first_free = idx;
                }
                break;
            }

            if (slot.state == 1 && (ev.timestamp_100ns > slot.last_ts_100ns) &&
                (ev.timestamp_100ns - slot.last_ts_100ns > kTtl100ns)) {
                slot.state = 2;
                if (active_count_ > 0) {
                    --active_count_;
                }
            }

            if (slot.state == 2) {
                if (first_free == kCapacity) {
                    first_free = idx;
                }
                continue;
            }

            if (slot.logon_id == ev.logon_id) {
                slot.last_ts_100ns = ev.timestamp_100ns;
                if (eid == 4624) {
                    res.is_duplicate_noise = true;
                } else if (eid == 4672) {
                    slot.privileged = 1;
                } else if (eid == 4776) {
                    slot.ntlm_checked = 1;
                } else if (eid == 4634 || eid == 4647) {
                    if (ev.timestamp_100ns >= slot.start_ts_100ns) {
                        slot.duration_100ns = ev.timestamp_100ns - slot.start_ts_100ns;
                    }
                    res.session_closed = true;
                    res.duration_100ns = slot.duration_100ns;
                    slot.state = 2;
                    if (active_count_ > 0) {
                        --active_count_;
                    }
                }
                return res;
            }

            if (slot.last_ts_100ns < oldest_ts) {
                oldest_ts = slot.last_ts_100ns;
                oldest_idx = idx;
            }
        }

        if (eid == 4634 || eid == 4647) {
            return res;
        }

        const std::size_t insert_idx = (first_free < kCapacity) ? first_free : oldest_idx;
        LogonSession& target = (*table_)[insert_idx];
        if (target.state != 1) {
            ++active_count_;
        }
        target.logon_id = ev.logon_id;
        target.entity_hash = ev.entity_hash;
        target.start_ts_100ns = ev.timestamp_100ns;
        target.last_ts_100ns = ev.timestamp_100ns;
        target.duration_100ns = 0;
        target.logon_type = ev.logon_type;
        target.privileged = (eid == 4672) ? 1 : 0;
        target.ntlm_checked = (eid == 4776) ? 1 : 0;
        target.state = 1;

        res.is_new_session = true;
        return res;
    }

    std::size_t active_sessions() const noexcept {
        return active_count_;
    }

private:
    std::unique_ptr<std::array<LogonSession, kCapacity>> table_;
    std::size_t active_count_{0};
};

}

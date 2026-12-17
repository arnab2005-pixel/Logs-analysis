#pragma once

#include "hash.hpp"
#include "logon_table.hpp"
#include "spsc_ring_buffer.hpp"
#include "types.hpp"
#include <array>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>

namespace hb {

struct CompiledRule {
    uint64_t entity_hash_match{0};
    uint64_t window_100ns{0};
    uint32_t rule_id{0};
    uint32_t status_code{0xFFFFFFFFU};
    uint32_t threshold{0};
    uint16_t event_id{0};
    uint16_t provider_id{0xFFFFU};
    uint8_t logon_type{0xFFU};
    uint8_t severity{static_cast<uint8_t>(Severity::MEDIUM)};
    uint8_t is_correlation{0};
    uint8_t _pad{0};
};

struct RuleBucket {
    static constexpr std::size_t kMaxRulesPerEventId = 8;
    std::array<CompiledRule, kMaxRulesPerEventId> rules{};
    uint8_t count{0};
};

struct CorrelationSlot {
    uint64_t entity_hash{0};
    uint64_t window_start_100ns{0};
    uint64_t last_alert_100ns{0};
    uint32_t rule_id{0};
    uint32_t count{0};
    uint8_t occupied{0};
};

struct EwmaWelfordState {
    double ewma{0.0};
    double mean{0.0};
    double m2{0.0};
    uint64_t last_sec{0};
    uint32_t current_sec_count{0};
    uint32_t sample_count{0};
};

class CountMinSketch {
public:
    static constexpr std::size_t kRows = 4;
    static constexpr std::size_t kCols = 4096;

    CountMinSketch() {
        table_.fill(0);
    }

    uint32_t insert_and_query(uint64_t entity_hash, uint16_t event_id, uint8_t logon_type) noexcept {
        const uint64_t key = entity_hash ^ (static_cast<uint64_t>(event_id) << 32) ^
                             (static_cast<uint64_t>(logon_type) << 48);
        constexpr uint64_t kSeeds[kRows] = {
            0x9e3779b97f4a7c15ULL,
            0xc2b2ae3d27d4eb4fULL,
            0x165667b19e3779f9ULL,
            0x85ebca77c2b2ae63ULL
        };

        uint32_t min_val = UINT32_MAX;
        for (std::size_t r = 0; r < kRows; ++r) {
            const std::size_t col = static_cast<std::size_t>(mix64(key ^ kSeeds[r])) & (kCols - 1);
            uint32_t& cell = table_[r * kCols + col];
            if (cell < UINT32_MAX) {
                ++cell;
            }
            if (cell < min_val) {
                min_val = cell;
            }
        }
        return min_val;
    }

private:
    std::array<uint32_t, kRows * kCols> table_{};
};

class AnomalyEngine {
public:
    static constexpr std::size_t kCorrCapacity = 8192;

    AnomalyEngine()
        : rule_table_(std::make_unique<std::array<RuleBucket, 65536>>()),
          corr_table_(std::make_unique<std::array<CorrelationSlot, kCorrCapacity>>()),
          ewma_table_(std::make_unique<std::array<EwmaWelfordState, 65536>>()) {
        load_builtin_defaults();
    }

    bool load_rules_from_file(const std::string& path) {
        std::ifstream ifs(path);
        if (!ifs.is_open()) {
            return false;
        }
        std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        if (content.empty()) {
            return false;
        }

        rule_table_->fill(RuleBucket{});
        std::size_t loaded = 0;
        std::size_t pos = 0;

        while (pos < content.size()) {
            const std::size_t obj_start = content.find('{', pos);
            if (obj_start == std::string::npos) {
                break;
            }
            const std::size_t obj_end = content.find('}', obj_start);
            if (obj_end == std::string::npos) {
                break;
            }
            std::string_view obj(content.data() + obj_start, obj_end - obj_start + 1);
            pos = obj_end + 1;

            if (obj.find("\"event_id\"") == std::string_view::npos) {
                continue;
            }

            CompiledRule rule{};
            rule.rule_id = static_cast<uint32_t>(extract_uint(obj, "rule_id", 1000 + loaded));
            rule.event_id = static_cast<uint16_t>(extract_uint(obj, "event_id", 0));
            rule.provider_id = static_cast<uint16_t>(extract_uint(obj, "provider_id", 0xFFFFU));
            rule.status_code = static_cast<uint32_t>(extract_uint(obj, "status_code", 0xFFFFFFFFU));
            rule.logon_type = static_cast<uint8_t>(extract_uint(obj, "logon_type", 0xFFU));
            rule.entity_hash_match = extract_uint(obj, "entity_hash", 0);
            rule.threshold = static_cast<uint32_t>(extract_uint(obj, "threshold", 0));
            const uint64_t win_sec = extract_uint(obj, "window_sec", 0);
            rule.window_100ns = win_sec * 10000000ULL;
            rule.severity = static_cast<uint8_t>(extract_severity(obj));
            rule.is_correlation = (extract_string(obj, "type") == "correlation" || rule.threshold > 1) ? 1 : 0;

            if (rule.event_id != 0 && add_rule(rule)) {
                ++loaded;
            }
        }
        return loaded > 0;
    }

    template <std::size_t AlertCap>
    void process_event(const NormalizedEvent& ev, SpscRingBuffer<AlertRecord, AlertCap>& alert_ring) noexcept {
        ++total_events_;

        const LogonUpdateResult logon_res = logon_table_.process(ev);

        const RuleBucket& bucket = (*rule_table_)[ev.event_id];
        for (uint8_t i = 0; i < bucket.count; ++i) {
            const CompiledRule& r = bucket.rules[i];
            if (r.provider_id != 0xFFFFU && r.provider_id != ev.provider_id) {
                continue;
            }
            if (r.status_code != 0xFFFFFFFFU && r.status_code != ev.status_code) {
                continue;
            }
            if (r.logon_type != 0xFFU && r.logon_type != ev.logon_type) {
                continue;
            }
            if (r.entity_hash_match != 0 && r.entity_hash_match != ev.entity_hash) {
                continue;
            }

            if (r.is_correlation) {
                const uint32_t cnt = update_correlation(r, ev);
                if (cnt >= r.threshold) {
                    emit_alert(ev, r.rule_id, static_cast<Severity>(r.severity),
                               DetectorType::CORRELATION, static_cast<float>(cnt), alert_ring);
                }
            } else {
                if (ev.event_id == 4624 && logon_res.is_duplicate_noise) {
                    continue;
                }
                emit_alert(ev, r.rule_id, static_cast<Severity>(r.severity),
                           DetectorType::SIGMA, 1.0f, alert_ring);
            }
        }

        update_ewma_welford(ev, alert_ring);

        const uint32_t cms_count = cms_.insert_and_query(ev.entity_hash, ev.event_id, ev.logon_type);
        if (total_events_ > 1000 && cms_count == 1 && is_security_relevant(ev.event_id)) {
            emit_alert(ev, 9001, Severity::LOW, DetectorType::NOVELTY, 1.0f, alert_ring);
        }
    }

    uint64_t total_events() const noexcept {
        return total_events_;
    }

    std::size_t active_sessions() const noexcept {
        return logon_table_.active_sessions();
    }

private:
    bool add_rule(const CompiledRule& r) noexcept {
        RuleBucket& bucket = (*rule_table_)[r.event_id];
        if (bucket.count >= RuleBucket::kMaxRulesPerEventId) {
            return false;
        }
        bucket.rules[bucket.count++] = r;
        return true;
    }

    void load_builtin_defaults() noexcept {
        add_rule(CompiledRule{0, 0, 1001, 0xFFFFFFFFU, 0, 4624, 0xFFFFU, 10, static_cast<uint8_t>(Severity::MEDIUM), 0, 0});
        add_rule(CompiledRule{0, 600000000ULL, 1002, 0xFFFFFFFFU, 5, 4625, 0xFFFFU, 0xFFU, static_cast<uint8_t>(Severity::HIGH), 1, 0});
        add_rule(CompiledRule{0, 0, 1003, 0xFFFFFFFFU, 0, 4672, 0xFFFFU, 0xFFU, static_cast<uint8_t>(Severity::LOW), 0, 0});
        add_rule(CompiledRule{0, 0, 1004, 0xFFFFFFFFU, 0, 4688, 0xFFFFU, 0xFFU, static_cast<uint8_t>(Severity::INFO), 0, 0});
        add_rule(CompiledRule{0, 0, 1005, 0xC000006AU, 0, 4776, 0xFFFFU, 0xFFU, static_cast<uint8_t>(Severity::MEDIUM), 0, 0});
        add_rule(CompiledRule{0, 0, 1006, 0xFFFFFFFFU, 0, 7045, 0xFFFFU, 0xFFU, static_cast<uint8_t>(Severity::HIGH), 0, 0});
    }

    uint32_t update_correlation(const CompiledRule& r, const NormalizedEvent& ev) noexcept {
        const uint64_t key = mix64(ev.entity_hash ^ (static_cast<uint64_t>(r.rule_id) << 32));
        const std::size_t start = static_cast<std::size_t>(key) & (kCorrCapacity - 1);
        std::size_t target = start;

        for (std::size_t i = 0; i < 16; ++i) {
            const std::size_t idx = (start + i) & (kCorrCapacity - 1);
            CorrelationSlot& slot = (*corr_table_)[idx];
            if (slot.occupied == 0) {
                slot.occupied = 1;
                slot.rule_id = r.rule_id;
                slot.entity_hash = ev.entity_hash;
                slot.window_start_100ns = ev.timestamp_100ns;
                slot.last_alert_100ns = 0;
                slot.count = 1;
                return 1;
            }
            if (slot.rule_id == r.rule_id && slot.entity_hash == ev.entity_hash) {
                if (ev.timestamp_100ns >= slot.window_start_100ns &&
                    (ev.timestamp_100ns - slot.window_start_100ns) <= r.window_100ns) {
                    ++slot.count;
                } else {
                    slot.window_start_100ns = ev.timestamp_100ns;
                    slot.count = 1;
                    slot.last_alert_100ns = 0;
                }
                if (slot.count >= r.threshold && slot.last_alert_100ns == slot.window_start_100ns) {
                    return 0;
                }
                if (slot.count >= r.threshold) {
                    slot.last_alert_100ns = slot.window_start_100ns;
                }
                return slot.count;
            }
            if (ev.timestamp_100ns > slot.window_start_100ns &&
                (ev.timestamp_100ns - slot.window_start_100ns) > r.window_100ns) {
                target = idx;
            }
        }

        CorrelationSlot& evict = (*corr_table_)[target];
        evict.occupied = 1;
        evict.rule_id = r.rule_id;
        evict.entity_hash = ev.entity_hash;
        evict.window_start_100ns = ev.timestamp_100ns;
        evict.last_alert_100ns = 0;
        evict.count = 1;
        return 1;
    }

    template <std::size_t AlertCap>
    void update_ewma_welford(const NormalizedEvent& ev, SpscRingBuffer<AlertRecord, AlertCap>& alert_ring) noexcept {
        EwmaWelfordState& st = (*ewma_table_)[ev.event_id];
        const uint64_t sec = ev.timestamp_100ns / 10000000ULL;

        if (st.last_sec == 0) {
            st.last_sec = sec;
            st.current_sec_count = 1;
            return;
        }

        if (sec == st.last_sec) {
            ++st.current_sec_count;
            return;
        }

        const double rate = static_cast<double>(st.current_sec_count);
        ++st.sample_count;
        if (st.sample_count == 1) {
            st.ewma = rate;
            st.mean = rate;
            st.m2 = 0.0;
        } else {
            constexpr double kAlpha = 0.1;
            st.ewma = kAlpha * rate + (1.0 - kAlpha) * st.ewma;
            const double delta = rate - st.mean;
            st.mean += delta / static_cast<double>(st.sample_count);
            const double delta2 = rate - st.mean;
            st.m2 += delta * delta2;
        }

        if (st.sample_count >= 10) {
            const double variance = st.m2 / static_cast<double>(st.sample_count - 1);
            const double stddev = std::sqrt(variance);
            if (stddev > 0.5) {
                const double z = (rate - st.mean) / stddev;
                if (z >= 4.0) {
                    const Severity sev = (z >= 7.0) ? Severity::CRITICAL : Severity::HIGH;
                    emit_alert(ev, 8001, sev, DetectorType::EWMA_ZSCORE,
                               static_cast<float>(z), alert_ring);
                }
            }
        }

        st.last_sec = sec;
        st.current_sec_count = 1;
    }

    template <std::size_t AlertCap>
    static void emit_alert(
        const NormalizedEvent& ev,
        uint32_t rule_id,
        Severity sev,
        DetectorType det,
        float score,
        SpscRingBuffer<AlertRecord, AlertCap>& alert_ring) noexcept {
        AlertRecord a{};
        a.timestamp_100ns = ev.timestamp_100ns;
        a.logon_id = ev.logon_id;
        a.entity_hash = ev.entity_hash;
        a.raw_payload_ref = ev.raw_payload_ref;
        a.pid = ev.pid;
        a.tid = ev.tid;
        a.status_code = ev.status_code;
        a.rule_id = rule_id;
        a.anomaly_score = score;
        a.event_id = ev.event_id;
        a.provider_id = ev.provider_id;
        a.logon_type = ev.logon_type;
        a.source = ev.source;
        a.severity = static_cast<uint8_t>(sev);
        a.detector_type = static_cast<uint8_t>(det);
        alert_ring.try_push(a);
    }

    static bool is_security_relevant(uint16_t eid) noexcept {
        return eid == 4624 || eid == 4625 || eid == 4672 || eid == 4688 || eid == 4776 || eid == 7045;
    }

    static std::string_view extract_string(std::string_view obj, std::string_view key) noexcept {
        std::size_t kpos = obj.find(key);
        if (kpos == std::string_view::npos) {
            return {};
        }
        std::size_t colon = obj.find(':', kpos + key.size());
        if (colon == std::string_view::npos) {
            return {};
        }
        std::size_t q1 = obj.find('"', colon + 1);
        if (q1 == std::string_view::npos) {
            return {};
        }
        std::size_t q2 = obj.find('"', q1 + 1);
        if (q2 == std::string_view::npos) {
            return {};
        }
        return obj.substr(q1 + 1, q2 - q1 - 1);
    }

    static uint64_t extract_uint(std::string_view obj, std::string_view key, uint64_t def) noexcept {
        std::size_t kpos = obj.find(key);
        if (kpos == std::string_view::npos) {
            return def;
        }
        std::size_t colon = obj.find(':', kpos + key.size());
        if (colon == std::string_view::npos) {
            return def;
        }
        std::size_t i = colon + 1;
        while (i < obj.size() && (obj[i] == ' ' || obj[i] == '\t' || obj[i] == '"')) {
            ++i;
        }
        if (i >= obj.size() || obj[i] == '*') {
            return def;
        }
        int base = 10;
        if (i + 1 < obj.size() && obj[i] == '0' && (obj[i + 1] == 'x' || obj[i + 1] == 'X')) {
            base = 16;
            i += 2;
        }
        uint64_t val = 0;
        bool any = false;
        while (i < obj.size()) {
            char c = obj[i];
            uint64_t d = 0;
            if (c >= '0' && c <= '9') {
                d = static_cast<uint64_t>(c - '0');
            } else if (base == 16 && c >= 'a' && c <= 'f') {
                d = static_cast<uint64_t>(c - 'a' + 10);
            } else if (base == 16 && c >= 'A' && c <= 'F') {
                d = static_cast<uint64_t>(c - 'A' + 10);
            } else {
                break;
            }
            val = val * static_cast<uint64_t>(base) + d;
            any = true;
            ++i;
        }
        return any ? val : def;
    }

    static Severity extract_severity(std::string_view obj) noexcept {
        const std::string_view s = extract_string(obj, "severity");
        if (s == "CRITICAL" || s == "critical") {
            return Severity::CRITICAL;
        }
        if (s == "HIGH" || s == "high") {
            return Severity::HIGH;
        }
        if (s == "MEDIUM" || s == "medium") {
            return Severity::MEDIUM;
        }
        if (s == "LOW" || s == "low") {
            return Severity::LOW;
        }
        return Severity::INFO;
    }

    std::unique_ptr<std::array<RuleBucket, 65536>> rule_table_;
    std::unique_ptr<std::array<CorrelationSlot, kCorrCapacity>> corr_table_;
    std::unique_ptr<std::array<EwmaWelfordState, 65536>> ewma_table_;
    LogonSessionTable logon_table_;
    CountMinSketch cms_;
    uint64_t total_events_{0};
};

}

#pragma once

#include <cstdint>
#include <type_traits>

namespace hb {

enum class SourceType : uint8_t {
    ETW = 0,
    EVTX = 1,
    FlatLog = 2
};

enum class Severity : uint8_t {
    INFO = 0,
    LOW = 1,
    MEDIUM = 2,
    HIGH = 3,
    CRITICAL = 4
};

enum class DetectorType : uint8_t {
    SIGMA = 0,
    CORRELATION = 1,
    EWMA_ZSCORE = 2,
    NOVELTY = 3
};

struct alignas(64) NormalizedEvent {
    uint64_t timestamp_100ns;
    uint64_t logon_id;
    uint64_t entity_hash;
    uint64_t raw_payload_ref;
    uint32_t pid;
    uint32_t tid;
    uint32_t status_code;
    uint16_t event_id;
    uint16_t provider_id;
    uint8_t logon_type;
    uint8_t opcode;
    uint8_t source;
    uint8_t _pad[13];
};

static_assert(sizeof(NormalizedEvent) == 64);
static_assert(alignof(NormalizedEvent) == 64);
static_assert(std::is_trivially_copyable_v<NormalizedEvent>);

struct alignas(64) AlertRecord {
    uint64_t timestamp_100ns;
    uint64_t logon_id;
    uint64_t entity_hash;
    uint64_t raw_payload_ref;
    uint32_t pid;
    uint32_t tid;
    uint32_t status_code;
    uint32_t rule_id;
    float anomaly_score;
    uint16_t event_id;
    uint16_t provider_id;
    uint8_t logon_type;
    uint8_t source;
    uint8_t severity;
    uint8_t detector_type;
    uint8_t _pad[4];
};

static_assert(sizeof(AlertRecord) == 64);
static_assert(alignof(AlertRecord) == 64);
static_assert(std::is_trivially_copyable_v<AlertRecord>);

}

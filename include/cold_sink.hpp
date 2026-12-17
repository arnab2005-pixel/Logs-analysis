#pragma once

#include "cold_arena.hpp"
#include "spsc_ring_buffer.hpp"
#include "types.hpp"
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <string>
#include <windows.h>

namespace hb {

struct TelemetryCounters {
    alignas(64) std::atomic<uint64_t> events_processed{0};
    alignas(64) std::atomic<uint64_t> event_drops{0};
    alignas(64) std::atomic<uint64_t> queue_depth{0};
    alignas(64) std::atomic<uint64_t> p99_ns{0};
};

class ColdSink {
public:
    static constexpr std::size_t kAlertRingCap = 16384;
    static constexpr std::size_t kStagingCap = 65536;
    static constexpr std::size_t kFlushThreshold = 49152;
    static constexpr uint32_t kFlushIntervalMs = 100;
    static constexpr uint32_t kMaxConsoleLinesPerSec = 20;

    ColdSink(
        SpscRingBuffer<AlertRecord, kAlertRingCap>& alert_ring,
        const ColdPathArena& arena,
        const TelemetryCounters& telemetry,
        std::atomic<bool>& stop_flag);

    ~ColdSink();

    ColdSink(const ColdSink&) = delete;
    ColdSink& operator=(const ColdSink&) = delete;

    bool open(const std::wstring& out_path);
    void run();
    void close();
    uint64_t alerts_written() const noexcept;

private:
    void format_and_stage(const AlertRecord& alert);
    void flush_staging();
    void mirror_high_alert(const AlertRecord& alert, std::string_view user, std::string_view ip, std::string_view cmd);
    void emit_telemetry_line(uint64_t now_ms);
    void write_console_line(const char* data, DWORD len);
    static const char* severity_str(uint8_t s) noexcept;
    static const char* detector_str(uint8_t d) noexcept;
    static const char* ntstatus_str(uint32_t code) noexcept;

    SpscRingBuffer<AlertRecord, kAlertRingCap>& alert_ring_;
    const ColdPathArena& arena_;
    const TelemetryCounters& telemetry_;
    std::atomic<bool>& stop_flag_;
    HANDLE file_handle_{INVALID_HANDLE_VALUE};
    HANDLE console_handle_{INVALID_HANDLE_VALUE};
    std::array<char, kStagingCap> staging_{};
    std::size_t staging_len_{0};
    uint64_t last_flush_ms_{0};
    uint64_t last_telemetry_ms_{0};
    uint64_t last_events_snapshot_{0};
    uint64_t console_window_ms_{0};
    uint32_t console_lines_this_sec_{0};
    alignas(64) std::atomic<uint64_t> alerts_written_{0};
};

}

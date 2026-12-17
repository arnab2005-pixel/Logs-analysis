#pragma once

#include "cold_arena.hpp"
#include "spsc_ring_buffer.hpp"
#include "types.hpp"
#include <atomic>
#include <cstdint>
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>

namespace hb {

class EtwIngestor {
public:
    static constexpr std::size_t kEventRingCap = 65536;

    EtwIngestor(
        SpscRingBuffer<NormalizedEvent, kEventRingCap>& event_ring,
        ColdPathArena& arena,
        std::atomic<bool>& stop_flag);

    ~EtwIngestor();

    EtwIngestor(const EtwIngestor&) = delete;
    EtwIngestor& operator=(const EtwIngestor&) = delete;

    bool start_and_run();
    void stop();
    uint64_t ingested_count() const noexcept;

private:
    static void WINAPI event_record_callback(PEVENT_RECORD record);
    static ULONG WINAPI buffer_callback(PEVENT_TRACE_LOGFILEW logfile);
    void on_event(PEVENT_RECORD record) noexcept;
    static uint16_t map_provider(const GUID& guid) noexcept;

    SpscRingBuffer<NormalizedEvent, kEventRingCap>& event_ring_;
    ColdPathArena& arena_;
    std::atomic<bool>& stop_flag_;
    TRACEHANDLE session_handle_{0};
    TRACEHANDLE trace_handle_{INVALID_PROCESSTRACE_HANDLE};
    alignas(64) std::atomic<uint64_t> ingested_{0};
};

}

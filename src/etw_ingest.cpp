#include "etw_ingest.hpp"
#include "hash.hpp"
#include <cstring>
#include <vector>

namespace hb {

namespace {

constexpr wchar_t kSessionName[] = L"HayabusaRTSession";

constexpr GUID kKernelProcessGuid = {
    0x22FB2CD6, 0x0E7B, 0x422B, {0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}
};

constexpr GUID kSecurityAuditingGuid = {
    0x54849625, 0x5478, 0x4994, {0xA5, 0xBA, 0x3E, 0x3B, 0x03, 0x28, 0xC3, 0x0D}
};

std::size_t extract_ascii_from_userdata(
    const uint8_t* data,
    uint16_t len,
    char* out_buf,
    std::size_t out_cap) noexcept {
    if (!data || len == 0 || out_cap == 0) {
        return 0;
    }
    std::size_t written = 0;
    std::size_t run = 0;
    std::size_t best_len = 0;
    std::size_t best_start = 0;

    for (uint16_t i = 0; i + 1 < len; i += 2) {
        const uint16_t ch = static_cast<uint16_t>(data[i]) | (static_cast<uint16_t>(data[i + 1]) << 8);
        if (ch >= 0x20 && ch <= 0x7E) {
            if (run == 0) {
                best_start = i;
            }
            ++run;
        } else {
            if (run >= 4 && run > best_len) {
                best_len = run;
                break;
            }
            run = 0;
        }
    }
    if (run >= 4 && best_len == 0) {
        best_len = run;
    }

    if (best_len >= 4) {
        const std::size_t n = best_len < out_cap ? best_len : out_cap;
        for (std::size_t j = 0; j < n; ++j) {
            out_buf[written++] = static_cast<char>(data[best_start + j * 2]);
        }
        return written;
    }

    const std::size_t n = len < out_cap ? len : out_cap;
    for (std::size_t i = 0; i < n; ++i) {
        const uint8_t b = data[i];
        if (b >= 0x20 && b <= 0x7E) {
            out_buf[written++] = static_cast<char>(b);
        }
    }
    return written;
}

}

EtwIngestor::EtwIngestor(
    SpscRingBuffer<NormalizedEvent, kEventRingCap>& event_ring,
    ColdPathArena& arena,
    std::atomic<bool>& stop_flag)
    : event_ring_(event_ring),
      arena_(arena),
      stop_flag_(stop_flag) {}

EtwIngestor::~EtwIngestor() {
    stop();
}

uint64_t EtwIngestor::ingested_count() const noexcept {
    return ingested_.load(std::memory_order_acquire);
}

uint16_t EtwIngestor::map_provider(const GUID& guid) noexcept {
    if (std::memcmp(&guid, &kSecurityAuditingGuid, sizeof(GUID)) == 0) {
        return 1;
    }
    if (std::memcmp(&guid, &kKernelProcessGuid, sizeof(GUID)) == 0) {
        return 2;
    }
    return 0;
}

void WINAPI EtwIngestor::event_record_callback(PEVENT_RECORD record) {
    if (!record || !record->UserContext) {
        return;
    }
    auto* self = static_cast<EtwIngestor*>(record->UserContext);
    self->on_event(record);
}

ULONG WINAPI EtwIngestor::buffer_callback(PEVENT_TRACE_LOGFILEW logfile) {
    if (!logfile || !logfile->Context) {
        return TRUE;
    }
    auto* self = static_cast<EtwIngestor*>(logfile->Context);
    return self->stop_flag_.load(std::memory_order_acquire) ? FALSE : TRUE;
}

void EtwIngestor::on_event(PEVENT_RECORD record) noexcept {
    char token_buf[256];
    const std::size_t token_len = extract_ascii_from_userdata(
        static_cast<const uint8_t*>(record->UserData),
        record->UserDataLength,
        token_buf,
        sizeof(token_buf));

    const std::string_view token(token_buf, token_len);
    const uint64_t payload_ref = arena_.push_fields({}, {}, token);

    NormalizedEvent ev{};
    ev.timestamp_100ns = static_cast<uint64_t>(record->EventHeader.TimeStamp.QuadPart);
    ev.logon_id = 0;
    ev.entity_hash = token_len > 0
        ? xxhash64(token)
        : mix64(static_cast<uint64_t>(record->EventHeader.ProcessId) ^
                (static_cast<uint64_t>(record->EventHeader.EventDescriptor.Id) << 32));
    ev.raw_payload_ref = payload_ref;
    ev.pid = record->EventHeader.ProcessId;
    ev.tid = record->EventHeader.ThreadId;
    ev.status_code = 0;
    ev.event_id = record->EventHeader.EventDescriptor.Id;
    ev.provider_id = map_provider(record->EventHeader.ProviderId);
    ev.logon_type = 0;
    ev.opcode = record->EventHeader.EventDescriptor.Opcode;
    ev.source = static_cast<uint8_t>(SourceType::ETW);

    if (record->UserData && record->UserDataLength >= 8 && ev.event_id == 1 && ev.provider_id == 2) {
        uint32_t child_pid = 0;
        std::memcpy(&child_pid, record->UserData, sizeof(uint32_t));
        if (child_pid != 0) {
            ev.pid = child_pid;
        }
        ev.event_id = 4688;
    }

    event_ring_.try_push(ev);
    ingested_.fetch_add(1, std::memory_order_relaxed);
}

bool EtwIngestor::start_and_run() {
    const std::size_t props_size = sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSessionName) + 64;
    std::vector<uint8_t> props_buf(props_size, 0);
    auto* props = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(props_buf.data());

    props->Wnode.BufferSize = static_cast<ULONG>(props_size);
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props->MaximumFileSize = 0;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    props->BufferSize = 64;
    props->MinimumBuffers = 8;
    props->MaximumBuffers = 32;

    ULONG status = StartTraceW(&session_handle_, kSessionName, props);
    if (status == ERROR_ALREADY_EXISTS) {
        ControlTraceW(0, kSessionName, props, EVENT_TRACE_CONTROL_STOP);
        std::memset(props_buf.data(), 0, props_size);
        props->Wnode.BufferSize = static_cast<ULONG>(props_size);
        props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props->Wnode.ClientContext = 1;
        props->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        props->BufferSize = 64;
        props->MinimumBuffers = 8;
        props->MaximumBuffers = 32;
        status = StartTraceW(&session_handle_, kSessionName, props);
    }

    if (status == ERROR_ACCESS_DENIED) {
        const char msg[] = "[ETW] ERROR_ACCESS_DENIED: Run from an elevated Administrator terminal for --live mode.\r\n";
        DWORD written = 0;
        WriteFile(GetStdHandle(STD_ERROR_HANDLE), msg, sizeof(msg) - 1, &written, nullptr);
        return false;
    }

    if (status != ERROR_SUCCESS) {
        return false;
    }

    EnableTraceEx2(
        session_handle_,
        &kKernelProcessGuid,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_INFORMATION,
        0x10,
        0,
        0,
        nullptr);

    EnableTraceEx2(
        session_handle_,
        &kSecurityAuditingGuid,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER,
        TRACE_LEVEL_INFORMATION,
        0,
        0,
        0,
        nullptr);

    EVENT_TRACE_LOGFILEW logfile{};
    logfile.LoggerName = const_cast<LPWSTR>(kSessionName);
    logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback = &EtwIngestor::event_record_callback;
    logfile.BufferCallback = &EtwIngestor::buffer_callback;
    logfile.Context = this;

    trace_handle_ = OpenTraceW(&logfile);
    if (trace_handle_ == INVALID_PROCESSTRACE_HANDLE) {
        stop();
        return false;
    }

    ULONG proc_status = ProcessTrace(&trace_handle_, 1, nullptr, nullptr);
    return proc_status == ERROR_SUCCESS || proc_status == ERROR_CANCELLED;
}

void EtwIngestor::stop() {
    if (trace_handle_ != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(trace_handle_);
        trace_handle_ = INVALID_PROCESSTRACE_HANDLE;
    }
    if (session_handle_ != 0) {
        const std::size_t props_size = sizeof(EVENT_TRACE_PROPERTIES) + sizeof(kSessionName) + 64;
        std::vector<uint8_t> props_buf(props_size, 0);
        auto* props = reinterpret_cast<PEVENT_TRACE_PROPERTIES>(props_buf.data());
        props->Wnode.BufferSize = static_cast<ULONG>(props_size);
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceW(session_handle_, kSessionName, props, EVENT_TRACE_CONTROL_STOP);
        session_handle_ = 0;
    }
}

}

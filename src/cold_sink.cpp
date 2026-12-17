#include "cold_sink.hpp"
#include <cstdio>
#include <cstring>

namespace hb {

namespace {

std::size_t append_escaped_json(char* dst, std::size_t cap, std::string_view sv) noexcept {
    std::size_t w = 0;
    for (char c : sv) {
        if (w + 2 >= cap) {
            break;
        }
        if (c == '"' || c == '\\') {
            dst[w++] = '\\';
            dst[w++] = c;
        } else if (static_cast<unsigned char>(c) >= 0x20 && static_cast<unsigned char>(c) <= 0x7E) {
            dst[w++] = c;
        }
    }
    return w;
}

}

ColdSink::ColdSink(
    SpscRingBuffer<AlertRecord, kAlertRingCap>& alert_ring,
    const ColdPathArena& arena,
    const TelemetryCounters& telemetry,
    std::atomic<bool>& stop_flag)
    : alert_ring_(alert_ring),
      arena_(arena),
      telemetry_(telemetry),
      stop_flag_(stop_flag) {
    console_handle_ = GetStdHandle(STD_OUTPUT_HANDLE);
}

ColdSink::~ColdSink() {
    close();
}

bool ColdSink::open(const std::wstring& out_path) {
    close();
    file_handle_ = CreateFileW(
        out_path.c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    return file_handle_ != INVALID_HANDLE_VALUE;
}

void ColdSink::close() {
    flush_staging();
    if (file_handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
    }
}

uint64_t ColdSink::alerts_written() const noexcept {
    return alerts_written_.load(std::memory_order_acquire);
}

const char* ColdSink::severity_str(uint8_t s) noexcept {
    switch (static_cast<Severity>(s)) {
        case Severity::INFO: return "INFO";
        case Severity::LOW: return "LOW";
        case Severity::MEDIUM: return "MEDIUM";
        case Severity::HIGH: return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
        default: return "UNKNOWN";
    }
}

const char* ColdSink::detector_str(uint8_t d) noexcept {
    switch (static_cast<DetectorType>(d)) {
        case DetectorType::SIGMA: return "SIGMA";
        case DetectorType::CORRELATION: return "CORRELATION";
        case DetectorType::EWMA_ZSCORE: return "EWMA_ZSCORE";
        case DetectorType::NOVELTY: return "NOVELTY";
        default: return "UNKNOWN";
    }
}

const char* ColdSink::ntstatus_str(uint32_t code) noexcept {
    switch (code) {
        case 0x00000000U: return "STATUS_SUCCESS";
        case 0xC0000064U: return "STATUS_NO_SUCH_USER";
        case 0xC000006AU: return "STATUS_WRONG_PASSWORD";
        case 0xC000006DU: return "STATUS_LOGON_FAILURE";
        case 0xC000006EU: return "STATUS_ACCOUNT_RESTRICTION";
        case 0xC0000070U: return "STATUS_INVALID_WORKSTATION";
        case 0xC0000071U: return "STATUS_PASSWORD_EXPIRED";
        case 0xC0000072U: return "STATUS_ACCOUNT_DISABLED";
        case 0xC0000234U: return "STATUS_ACCOUNT_LOCKED_OUT";
        default: return "STATUS_OTHER";
    }
}

void ColdSink::write_console_line(const char* data, DWORD len) {
    if (console_handle_ == INVALID_HANDLE_VALUE || !console_handle_) {
        return;
    }
    DWORD mode = 0;
    DWORD written = 0;
    if (GetConsoleMode(console_handle_, &mode)) {
        WriteConsoleA(console_handle_, data, len, &written, nullptr);
    } else {
        WriteFile(console_handle_, data, len, &written, nullptr);
    }
}

void ColdSink::flush_staging() {
    if (staging_len_ == 0 || file_handle_ == INVALID_HANDLE_VALUE) {
        return;
    }
    DWORD written = 0;
    WriteFile(file_handle_, staging_.data(), static_cast<DWORD>(staging_len_), &written, nullptr);
    staging_len_ = 0;
}

void ColdSink::mirror_high_alert(
    const AlertRecord& alert,
    std::string_view user,
    std::string_view ip,
    std::string_view cmd) {
    if (alert.severity < static_cast<uint8_t>(Severity::HIGH)) {
        return;
    }
    const uint64_t now_ms = GetTickCount64();
    if (now_ms - console_window_ms_ >= 1000) {
        console_window_ms_ = now_ms;
        console_lines_this_sec_ = 0;
    }
    if (console_lines_this_sec_ >= kMaxConsoleLinesPerSec) {
        return;
    }
    ++console_lines_this_sec_;

    char line[512];
    int n = std::snprintf(
        line,
        sizeof(line),
        "[%s][%s] Rule=%u EventID=%u PID=%u Score=%.2f User=%.*s IP=%.*s Cmd=%.*s\r\n",
        severity_str(alert.severity),
        detector_str(alert.detector_type),
        alert.rule_id,
        alert.event_id,
        alert.pid,
        alert.anomaly_score,
        static_cast<int>(user.size() > 32 ? 32 : user.size()),
        user.data() ? user.data() : "",
        static_cast<int>(ip.size() > 32 ? 32 : ip.size()),
        ip.data() ? ip.data() : "",
        static_cast<int>(cmd.size() > 128 ? 128 : cmd.size()),
        cmd.data() ? cmd.data() : "");
    if (n > 0) {
        write_console_line(line, static_cast<DWORD>(n));
    }
}

void ColdSink::format_and_stage(const AlertRecord& alert) {
    std::string_view user;
    std::string_view ip;
    std::string_view cmd;
    arena_.read_fields(alert.raw_payload_ref, user, ip, cmd);

    char user_esc[512];
    char ip_esc[256];
    char cmd_esc[2048];
    const std::size_t ulen = append_escaped_json(user_esc, sizeof(user_esc) - 1, user);
    const std::size_t ilen = append_escaped_json(ip_esc, sizeof(ip_esc) - 1, ip);
    const std::size_t clen = append_escaped_json(cmd_esc, sizeof(cmd_esc) - 1, cmd);
    user_esc[ulen] = '\0';
    ip_esc[ilen] = '\0';
    cmd_esc[clen] = '\0';

    char rec[4096];
    const int len = std::snprintf(
        rec,
        sizeof(rec),
        "{\"ts\":%llu,\"rule_id\":%u,\"severity\":\"%s\",\"detector\":\"%s\","
        "\"event_id\":%u,\"provider_id\":%u,\"pid\":%u,\"tid\":%u,"
        "\"logon_id\":\"0x%llx\",\"logon_type\":%u,\"status\":\"0x%08x\",\"status_text\":\"%s\","
        "\"entity_hash\":\"0x%016llx\",\"score\":%.3f,"
        "\"user\":\"%s\",\"ip\":\"%s\",\"cmd\":\"%s\"}\n",
        static_cast<unsigned long long>(alert.timestamp_100ns),
        alert.rule_id,
        severity_str(alert.severity),
        detector_str(alert.detector_type),
        alert.event_id,
        alert.provider_id,
        alert.pid,
        alert.tid,
        static_cast<unsigned long long>(alert.logon_id),
        alert.logon_type,
        alert.status_code,
        ntstatus_str(alert.status_code),
        static_cast<unsigned long long>(alert.entity_hash),
        alert.anomaly_score,
        user_esc,
        ip_esc,
        cmd_esc);

    if (len <= 0) {
        return;
    }

    const std::size_t u_len = static_cast<std::size_t>(len);
    if (staging_len_ + u_len > kStagingCap) {
        flush_staging();
    }
    if (u_len <= kStagingCap) {
        std::memcpy(staging_.data() + staging_len_, rec, u_len);
        staging_len_ += u_len;
    }
    if (staging_len_ >= kFlushThreshold) {
        flush_staging();
        last_flush_ms_ = GetTickCount64();
    }

    alerts_written_.fetch_add(1, std::memory_order_relaxed);
    mirror_high_alert(alert, user, ip, cmd);
}

void ColdSink::emit_telemetry_line(uint64_t now_ms) {
    const uint64_t total_ev = telemetry_.events_processed.load(std::memory_order_acquire);
    const uint64_t drops = telemetry_.event_drops.load(std::memory_order_acquire);
    const uint64_t qdepth = telemetry_.queue_depth.load(std::memory_order_acquire);
    const uint64_t p99 = telemetry_.p99_ns.load(std::memory_order_acquire);
    const uint64_t alerts = alerts_written_.load(std::memory_order_acquire);

    const uint64_t elapsed_ms = now_ms > last_telemetry_ms_ ? (now_ms - last_telemetry_ms_) : 1000;
    const uint64_t delta_ev = total_ev >= last_events_snapshot_ ? (total_ev - last_events_snapshot_) : 0;
    const uint64_t ev_per_sec = (delta_ev * 1000ULL) / elapsed_ms;

    last_events_snapshot_ = total_ev;
    last_telemetry_ms_ = now_ms;

    char line[256];
    const int n = std::snprintf(
        line,
        sizeof(line),
        "[TELEMETRY] Events/s: %llu | Drops: %llu | Alerts: %llu | Queue Depth: %llu | P99 ns: %llu\r\n",
        static_cast<unsigned long long>(ev_per_sec),
        static_cast<unsigned long long>(drops),
        static_cast<unsigned long long>(alerts),
        static_cast<unsigned long long>(qdepth),
        static_cast<unsigned long long>(p99));
    if (n > 0) {
        write_console_line(line, static_cast<DWORD>(n));
    }
}

void ColdSink::run() {
    last_flush_ms_ = GetTickCount64();
    last_telemetry_ms_ = last_flush_ms_;
    console_window_ms_ = last_flush_ms_;

    AlertRecord alert{};
    while (true) {
        bool drained = false;
        while (alert_ring_.try_pop(alert)) {
            format_and_stage(alert);
            drained = true;
        }

        const uint64_t now_ms = GetTickCount64();
        if (staging_len_ > 0 && (now_ms - last_flush_ms_ >= kFlushIntervalMs)) {
            flush_staging();
            last_flush_ms_ = now_ms;
        }

        if (now_ms - last_telemetry_ms_ >= 1000) {
            emit_telemetry_line(now_ms);
        }

        if (stop_flag_.load(std::memory_order_acquire) && !drained) {
            while (alert_ring_.try_pop(alert)) {
                format_and_stage(alert);
            }
            flush_staging();
            break;
        }

        if (!drained) {
            Sleep(1);
        }
    }
}

}

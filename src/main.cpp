#include "anomaly_engine.hpp"
#include "cold_arena.hpp"
#include "cold_sink.hpp"
#include "etw_ingest.hpp"
#include "evtx_mmap.hpp"
#include "hash.hpp"
#include "spsc_ring_buffer.hpp"
#include "types.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <immintrin.h>
#include <memory>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>

namespace {

std::atomic<bool>* g_stop_ptr = nullptr;

BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        if (g_stop_ptr) {
            g_stop_ptr->store(true, std::memory_order_release);
        }
        return TRUE;
    }
    return FALSE;
}

void pin_current_thread(uint32_t core_index) noexcept {
    const DWORD_PTR mask = static_cast<DWORD_PTR>(1ULL) << (core_index % 64);
    SetThreadAffinityMask(GetCurrentThread(), mask);
}

std::wstring utf8_to_wide(const std::string& s) {
    if (s.empty()) {
        return {};
    }
    const int needed = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed);
    return out;
}

void print_usage() {
    std::printf(
        "Usage: hayabusa_rt [--live | --evtx <path> | --benchmark] [--rules <path>] [--out <alerts.jsonl>]\n");
}

}

int main(int argc, char** argv) {
    bool mode_live = false;
    bool mode_bench = false;
    std::string evtx_path;
    std::string rules_path = "rules/default_rules.json";
    std::string out_path = "alerts.jsonl";

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];
        if (arg == "--live") {
            mode_live = true;
        } else if (arg == "--benchmark") {
            mode_bench = true;
        } else if (arg == "--evtx" && i + 1 < argc) {
            evtx_path = argv[++i];
        } else if (arg == "--rules" && i + 1 < argc) {
            rules_path = argv[++i];
        } else if (arg == "--out" && i + 1 < argc) {
            out_path = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        }
    }

    if (!mode_live && !mode_bench && evtx_path.empty()) {
        print_usage();
        return 1;
    }

    auto event_ring = std::make_unique<hb::SpscRingBuffer<hb::NormalizedEvent, 65536>>();
    auto alert_ring = std::make_unique<hb::SpscRingBuffer<hb::AlertRecord, 16384>>();
    auto arena = std::make_unique<hb::ColdPathArena>();
    auto engine = std::make_unique<hb::AnomalyEngine>();
    hb::TelemetryCounters telemetry{};

    engine->load_rules_from_file(rules_path);

    std::atomic<bool> stop_ingest{false};
    std::atomic<bool> stop_detector{false};
    std::atomic<bool> stop_sink{false};
    g_stop_ptr = &stop_ingest;
    SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

    hb::ColdSink sink(*alert_ring, *arena, telemetry, stop_sink);
    if (!sink.open(utf8_to_wide(out_path))) {
        std::fprintf(stderr, "Failed to open output file: %s\n", out_path.c_str());
        return 1;
    }

    constexpr std::size_t kBenchEvents = 1000000;
    std::vector<uint64_t> bench_latencies;
    if (mode_bench) {
        bench_latencies.reserve(kBenchEvents);
    }

    LARGE_INTEGER qpc_freq{};
    QueryPerformanceFrequency(&qpc_freq);

    std::thread sink_thread([&]() {
        pin_current_thread(2);
        sink.run();
    });

    std::thread detector_thread([&]() {
        pin_current_thread(1);
        hb::NormalizedEvent ev{};
        uint64_t processed = 0;

        while (true) {
            if (event_ring->try_pop(ev)) {
                if (mode_bench) {
                    LARGE_INTEGER now_qpc{};
                    QueryPerformanceCounter(&now_qpc);
                    const uint64_t delta = static_cast<uint64_t>(now_qpc.QuadPart) - ev.raw_payload_ref;
                    bench_latencies.push_back(delta);
                }
                engine->process_event(ev, *alert_ring);
                ++processed;
                if ((processed & 1023ULL) == 0) {
                    telemetry.events_processed.store(processed, std::memory_order_release);
                    telemetry.event_drops.store(event_ring->drops(), std::memory_order_release);
                    telemetry.queue_depth.store(event_ring->approx_size(), std::memory_order_release);
                }
            } else {
                if (stop_detector.load(std::memory_order_acquire)) {
                    while (event_ring->try_pop(ev)) {
                        if (mode_bench) {
                            LARGE_INTEGER now_qpc{};
                            QueryPerformanceCounter(&now_qpc);
                            const uint64_t delta = static_cast<uint64_t>(now_qpc.QuadPart) - ev.raw_payload_ref;
                            bench_latencies.push_back(delta);
                        }
                        engine->process_event(ev, *alert_ring);
                        ++processed;
                    }
                    break;
                }
                _mm_pause();
            }
        }
        telemetry.events_processed.store(processed, std::memory_order_release);
        telemetry.event_drops.store(event_ring->drops(), std::memory_order_release);
        telemetry.queue_depth.store(0, std::memory_order_release);
    });

    if (mode_bench) {
        pin_current_thread(0);
        const uint16_t sample_eids[6] = {4624, 4625, 4672, 4688, 4776, 7045};
        LARGE_INTEGER t_start{};
        QueryPerformanceCounter(&t_start);

        for (std::size_t i = 0; i < kBenchEvents; ++i) {
            hb::NormalizedEvent ev{};
            ev.timestamp_100ns = 133000000000000000ULL + (i / 1000ULL) * 10000000ULL;
            ev.logon_id = 0x10000ULL + (i & 1023ULL);
            ev.entity_hash = hb::mix64(i & 255ULL);
            ev.pid = 1000 + static_cast<uint32_t>(i & 511U);
            ev.tid = 2000 + static_cast<uint32_t>(i & 63U);
            ev.event_id = sample_eids[i % 6];
            ev.provider_id = 1;
            ev.logon_type = (ev.event_id == 4624) ? 10 : 3;
            ev.status_code = (ev.event_id == 4776) ? 0xC000006AU : 0;
            ev.source = static_cast<uint8_t>(hb::SourceType::FlatLog);

            LARGE_INTEGER ev_qpc{};
            QueryPerformanceCounter(&ev_qpc);
            ev.raw_payload_ref = static_cast<uint64_t>(ev_qpc.QuadPart);

            while (!event_ring->try_push(ev)) {
                _mm_pause();
            }
        }

        stop_detector.store(true, std::memory_order_release);
        detector_thread.join();

        LARGE_INTEGER t_end{};
        QueryPerformanceCounter(&t_end);

        stop_sink.store(true, std::memory_order_release);
        sink_thread.join();
        sink.close();

        const double elapsed_sec = static_cast<double>(t_end.QuadPart - t_start.QuadPart) /
                                   static_cast<double>(qpc_freq.QuadPart);
        const double throughput = static_cast<double>(kBenchEvents) / elapsed_sec;

        auto ticks_to_ns = [&](uint64_t ticks) -> uint64_t {
            return (ticks * 1000000000ULL) / static_cast<uint64_t>(qpc_freq.QuadPart);
        };

        uint64_t p50 = 0;
        uint64_t p99 = 0;
        uint64_t p999 = 0;
        if (!bench_latencies.empty()) {
            std::sort(bench_latencies.begin(), bench_latencies.end());
            const std::size_t n = bench_latencies.size();
            p50 = ticks_to_ns(bench_latencies[(n * 50) / 100]);
            p99 = ticks_to_ns(bench_latencies[(n * 99) / 100]);
            p999 = ticks_to_ns(bench_latencies[(n * 999) / 1000]);
        }

        std::printf(
            "\n[BENCHMARK] Events: %zu | Elapsed: %.4f s | Throughput: %.0f ev/s\n"
            "[BENCHMARK] Latency p50: %llu ns | p99: %llu ns | p99.9: %llu ns | Drops: %llu | Alerts: %llu\n",
            kBenchEvents,
            elapsed_sec,
            throughput,
            static_cast<unsigned long long>(p50),
            static_cast<unsigned long long>(p99),
            static_cast<unsigned long long>(p999),
            static_cast<unsigned long long>(event_ring->drops()),
            static_cast<unsigned long long>(sink.alerts_written()));
    } else if (!evtx_path.empty()) {
        pin_current_thread(0);
        hb::EvtxMmapReader reader(*event_ring, *arena);
        if (!reader.open(utf8_to_wide(evtx_path))) {
            std::fprintf(stderr, "Failed to mmap EVTX file: %s\n", evtx_path.c_str());
            stop_detector.store(true, std::memory_order_release);
            detector_thread.join();
            stop_sink.store(true, std::memory_order_release);
            sink_thread.join();
            return 1;
        }
        const uint64_t count = reader.process_all();
        reader.close();
        stop_detector.store(true, std::memory_order_release);
        detector_thread.join();
        stop_sink.store(true, std::memory_order_release);
        sink_thread.join();
        sink.close();
        std::printf("[EVTX] Processed %llu records, emitted %llu alerts.\n",
                    static_cast<unsigned long long>(count),
                    static_cast<unsigned long long>(sink.alerts_written()));
    } else if (mode_live) {
        pin_current_thread(0);
        hb::EtwIngestor etw(*event_ring, *arena, stop_ingest);
        std::printf("[LIVE] Starting ETW real-time ingestion (Ctrl+C to stop)...\n");
        if (!etw.start_and_run()) {
            std::fprintf(stderr, "[LIVE] ETW ingestion failed or stopped.\n");
        }
        stop_detector.store(true, std::memory_order_release);
        detector_thread.join();
        stop_sink.store(true, std::memory_order_release);
        sink_thread.join();
        sink.close();
    }

    return 0;
}

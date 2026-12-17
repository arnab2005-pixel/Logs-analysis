#pragma once

#include "cold_arena.hpp"
#include "spsc_ring_buffer.hpp"
#include "types.hpp"
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <windows.h>

namespace hb {

class EvtxMmapReader {
public:
    static constexpr std::size_t kEventRingCap = 65536;

    EvtxMmapReader(
        SpscRingBuffer<NormalizedEvent, kEventRingCap>& event_ring,
        ColdPathArena& arena);

    ~EvtxMmapReader();

    EvtxMmapReader(const EvtxMmapReader&) = delete;
    EvtxMmapReader& operator=(const EvtxMmapReader&) = delete;

    bool open(const std::wstring& path);
    void close();
    std::span<const std::byte> mapped_view() const noexcept;
    uint64_t process_all();

private:
    void parse_chunk(std::span<const std::byte> chunk, uint64_t& count) noexcept;

    SpscRingBuffer<NormalizedEvent, kEventRingCap>& event_ring_;
    ColdPathArena& arena_;
    HANDLE file_handle_{INVALID_HANDLE_VALUE};
    HANDLE mapping_handle_{nullptr};
    const std::byte* view_{nullptr};
    std::size_t file_size_{0};
};

}

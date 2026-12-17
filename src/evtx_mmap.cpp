#include "evtx_mmap.hpp"
#include "hash.hpp"
#include <cstring>

namespace hb {

namespace {

constexpr std::size_t kEvtxHeaderSize = 4096;
constexpr std::size_t kEvtxChunkSize = 65536;
constexpr uint32_t kEvtxRecordMagic = 0x00002A2A;

uint16_t read_u16(const std::byte* p) noexcept {
    uint16_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint32_t read_u32(const std::byte* p) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint64_t read_u64(const std::byte* p) noexcept {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

uint16_t scan_binxml_event_id(std::span<const std::byte> binxml) noexcept {
    for (std::size_t i = 0; i + 6 < binxml.size(); ++i) {
        if (static_cast<uint8_t>(binxml[i]) == 0x06 &&
            static_cast<uint8_t>(binxml[i + 1]) == 0x00) {
            const uint16_t candidate = read_u16(binxml.data() + i + 2);
            if (candidate >= 1 && candidate <= 65000) {
                return candidate;
            }
        }
    }
    return 0;
}

}

EvtxMmapReader::EvtxMmapReader(
    SpscRingBuffer<NormalizedEvent, kEventRingCap>& event_ring,
    ColdPathArena& arena)
    : event_ring_(event_ring),
      arena_(arena) {}

EvtxMmapReader::~EvtxMmapReader() {
    close();
}

bool EvtxMmapReader::open(const std::wstring& path) {
    close();
    file_handle_ = CreateFileW(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr);
    if (file_handle_ == INVALID_HANDLE_VALUE) {
        return false;
    }

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(file_handle_, &sz) || sz.QuadPart < static_cast<LONGLONG>(kEvtxHeaderSize)) {
        close();
        return false;
    }
    file_size_ = static_cast<std::size_t>(sz.QuadPart);

    mapping_handle_ = CreateFileMappingW(file_handle_, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!mapping_handle_) {
        close();
        return false;
    }

    view_ = static_cast<const std::byte*>(MapViewOfFile(mapping_handle_, FILE_MAP_READ, 0, 0, 0));
    if (!view_) {
        close();
        return false;
    }

    if (std::memcmp(view_, "ElfFile\0", 8) != 0) {
        close();
        return false;
    }
    return true;
}

void EvtxMmapReader::close() {
    if (view_) {
        UnmapViewOfFile(view_);
        view_ = nullptr;
    }
    if (mapping_handle_) {
        CloseHandle(mapping_handle_);
        mapping_handle_ = nullptr;
    }
    if (file_handle_ != INVALID_HANDLE_VALUE) {
        CloseHandle(file_handle_);
        file_handle_ = INVALID_HANDLE_VALUE;
    }
    file_size_ = 0;
}

std::span<const std::byte> EvtxMmapReader::mapped_view() const noexcept {
    if (!view_ || file_size_ == 0) {
        return {};
    }
    return std::span<const std::byte>(view_, file_size_);
}

uint64_t EvtxMmapReader::process_all() {
    if (!view_ || file_size_ <= kEvtxHeaderSize) {
        return 0;
    }
    uint64_t total = 0;
    std::size_t offset = kEvtxHeaderSize;
    while (offset + kEvtxChunkSize <= file_size_) {
        std::span<const std::byte> chunk(view_ + offset, kEvtxChunkSize);
        if (std::memcmp(chunk.data(), "ElfChnk\0", 8) == 0) {
            parse_chunk(chunk, total);
        }
        offset += kEvtxChunkSize;
    }
    return total;
}

void EvtxMmapReader::parse_chunk(std::span<const std::byte> chunk, uint64_t& count) noexcept {
    const uint32_t free_space_off = read_u32(chunk.data() + 48);
    const std::size_t limit = (free_space_off > 512 && free_space_off <= kEvtxChunkSize)
        ? free_space_off
        : kEvtxChunkSize;

    std::size_t pos = 512;
    while (pos + 28 <= limit) {
        const uint32_t magic = read_u32(chunk.data() + pos);
        if (magic != kEvtxRecordMagic) {
            break;
        }
        const uint32_t rec_size = read_u32(chunk.data() + pos + 4);
        if (rec_size < 28 || pos + rec_size > limit) {
            break;
        }

        const uint64_t rec_id = read_u64(chunk.data() + pos + 8);
        const uint64_t ts = read_u64(chunk.data() + pos + 16);
        const std::span<const std::byte> binxml = chunk.subspan(pos + 24, rec_size - 28);

        const uint64_t ehash = xxhash64(binxml);
        const uint64_t ref = arena_.push_fields({}, {}, {});

        NormalizedEvent ev{};
        ev.timestamp_100ns = ts;
        ev.logon_id = 0;
        ev.entity_hash = ehash;
        ev.raw_payload_ref = ref;
        ev.pid = static_cast<uint32_t>(rec_id & 0xFFFFFFFFU);
        ev.tid = 0;
        ev.status_code = 0;
        ev.event_id = scan_binxml_event_id(binxml);
        ev.provider_id = 1;
        ev.logon_type = 0;
        ev.opcode = 0;
        ev.source = static_cast<uint8_t>(SourceType::EVTX);

        while (!event_ring_.try_push(ev)) {
            YieldProcessor();
        }
        ++count;
        pos += rec_size;
    }
}

}

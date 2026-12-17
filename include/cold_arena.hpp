#pragma once

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <string_view>

namespace hb {

struct ArenaSliceHeader {
    uint16_t user_len;
    uint16_t ip_len;
    uint16_t cmd_len;
    uint16_t flags;
};

static_assert(sizeof(ArenaSliceHeader) == 8);

class ColdPathArena {
public:
    static constexpr std::size_t kDefaultCapacity = 64ULL * 1024ULL * 1024ULL;
    static constexpr uint64_t kInvalidRef = UINT64_MAX;

    explicit ColdPathArena(std::size_t capacity = kDefaultCapacity)
        : capacity_(capacity),
          buffer_(std::make_unique<uint8_t[]>(capacity)) {}

    ColdPathArena(const ColdPathArena&) = delete;
    ColdPathArena& operator=(const ColdPathArena&) = delete;

    uint64_t push_fields(
        std::string_view user,
        std::string_view ip,
        std::string_view cmd) noexcept {
        const uint16_t ulen = static_cast<uint16_t>(user.size() > 512 ? 512 : user.size());
        const uint16_t ilen = static_cast<uint16_t>(ip.size() > 128 ? 128 : ip.size());
        const uint16_t clen = static_cast<uint16_t>(cmd.size() > 4096 ? 4096 : cmd.size());
        const std::size_t payload_bytes = sizeof(ArenaSliceHeader) + ulen + ilen + clen;
        const std::size_t aligned_bytes = (payload_bytes + 7ULL) & ~7ULL;

        if (aligned_bytes > capacity_) {
            return kInvalidRef;
        }

        uint64_t pos = write_pos_.load(std::memory_order_relaxed);
        std::size_t offset = static_cast<std::size_t>(pos % capacity_);
        if (offset + aligned_bytes > capacity_) {
            pos += (capacity_ - offset);
            offset = 0;
        }

        ArenaSliceHeader hdr{};
        hdr.user_len = ulen;
        hdr.ip_len = ilen;
        hdr.cmd_len = clen;
        hdr.flags = 1;

        uint8_t* dst = buffer_.get() + offset;
        std::memcpy(dst, &hdr, sizeof(hdr));
        dst += sizeof(hdr);
        if (ulen > 0) {
            std::memcpy(dst, user.data(), ulen);
            dst += ulen;
        }
        if (ilen > 0) {
            std::memcpy(dst, ip.data(), ilen);
            dst += ilen;
        }
        if (clen > 0) {
            std::memcpy(dst, cmd.data(), clen);
        }

        write_pos_.store(pos + aligned_bytes, std::memory_order_release);
        return pos;
    }

    bool read_fields(
        uint64_t ref,
        std::string_view& out_user,
        std::string_view& out_ip,
        std::string_view& out_cmd) const noexcept {
        if (ref == kInvalidRef) {
            return false;
        }
        const uint64_t current_write = write_pos_.load(std::memory_order_acquire);
        if (ref >= current_write || (current_write - ref) > capacity_) {
            return false;
        }

        const std::size_t offset = static_cast<std::size_t>(ref % capacity_);
        if (offset + sizeof(ArenaSliceHeader) > capacity_) {
            return false;
        }

        ArenaSliceHeader hdr{};
        const uint8_t* src = buffer_.get() + offset;
        std::memcpy(&hdr, src, sizeof(hdr));
        if (hdr.flags != 1) {
            return false;
        }

        const std::size_t total = sizeof(ArenaSliceHeader) + hdr.user_len + hdr.ip_len + hdr.cmd_len;
        if (offset + total > capacity_) {
            return false;
        }
        if (ref + total > current_write) {
            return false;
        }

        const char* p = reinterpret_cast<const char*>(src + sizeof(ArenaSliceHeader));
        out_user = std::string_view(p, hdr.user_len);
        p += hdr.user_len;
        out_ip = std::string_view(p, hdr.ip_len);
        p += hdr.ip_len;
        out_cmd = std::string_view(p, hdr.cmd_len);
        return true;
    }

private:
    std::size_t capacity_;
    std::unique_ptr<uint8_t[]> buffer_;
    alignas(64) std::atomic<uint64_t> write_pos_{0};
};

}

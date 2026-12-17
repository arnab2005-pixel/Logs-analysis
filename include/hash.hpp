#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string_view>

namespace hb {

inline constexpr uint64_t rotl64(uint64_t x, int r) noexcept {
    return (x << r) | (x >> (64 - r));
}

inline uint64_t read64_unaligned(const uint8_t* p) noexcept {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint32_t read32_unaligned(const uint8_t* p) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

inline uint64_t xxhash64(const void* input, std::size_t len, uint64_t seed = 0) noexcept {
    constexpr uint64_t P1 = 11400714785074694791ULL;
    constexpr uint64_t P2 = 14029467366897019727ULL;
    constexpr uint64_t P3 = 1609587929392839161ULL;
    constexpr uint64_t P4 = 9650029242287828579ULL;
    constexpr uint64_t P5 = 2870177450012600261ULL;

    const auto* p = static_cast<const uint8_t*>(input);
    const uint8_t* const end = p + len;
    uint64_t h64 = 0;

    if (len >= 32) {
        const uint8_t* const limit = end - 32;
        uint64_t v1 = seed + P1 + P2;
        uint64_t v2 = seed + P2;
        uint64_t v3 = seed;
        uint64_t v4 = seed - P1;

        do {
            v1 = rotl64(v1 + read64_unaligned(p) * P2, 31) * P1;
            p += 8;
            v2 = rotl64(v2 + read64_unaligned(p) * P2, 31) * P1;
            p += 8;
            v3 = rotl64(v3 + read64_unaligned(p) * P2, 31) * P1;
            p += 8;
            v4 = rotl64(v4 + read64_unaligned(p) * P2, 31) * P1;
            p += 8;
        } while (p <= limit);

        h64 = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18);

        auto merge = [&](uint64_t& acc, uint64_t val) noexcept {
            val = rotl64(val * P2, 31) * P1;
            acc ^= val;
            acc = acc * P1 + P4;
        };

        merge(h64, v1);
        merge(h64, v2);
        merge(h64, v3);
        merge(h64, v4);
    } else {
        h64 = seed + P5;
    }

    h64 += static_cast<uint64_t>(len);

    while (p + 8 <= end) {
        uint64_t k1 = rotl64(read64_unaligned(p) * P2, 31) * P1;
        h64 ^= k1;
        h64 = rotl64(h64, 27) * P1 + P4;
        p += 8;
    }

    if (p + 4 <= end) {
        h64 ^= static_cast<uint64_t>(read32_unaligned(p)) * P1;
        h64 = rotl64(h64, 23) * P2 + P3;
        p += 4;
    }

    while (p < end) {
        h64 ^= static_cast<uint64_t>(*p) * P5;
        h64 = rotl64(h64, 11) * P1;
        ++p;
    }

    h64 ^= h64 >> 33;
    h64 *= P2;
    h64 ^= h64 >> 29;
    h64 *= P3;
    h64 ^= h64 >> 32;
    return h64;
}

inline uint64_t xxhash64(std::span<const std::byte> data, uint64_t seed = 0) noexcept {
    return xxhash64(data.data(), data.size(), seed);
}

inline uint64_t xxhash64(std::string_view sv, uint64_t seed = 0) noexcept {
    return xxhash64(sv.data(), sv.size(), seed);
}

inline constexpr uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

}

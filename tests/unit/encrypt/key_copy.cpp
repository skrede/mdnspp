#include "mdnspp/encrypt/key_copy.h"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstddef>
#include <utility>
#include <algorithm>

using mdnspp::encrypt::key_copy;

namespace {

std::array<std::byte, 32> filled(std::byte value)
{
    std::array<std::byte, 32> bytes;
    bytes.fill(value);
    return bytes;
}

bool all_zero(const key_copy &key)
{
    return std::ranges::all_of(key.bytes, [](std::byte b) { return b == std::byte{0}; });
}

}

TEST_CASE("key_copy: a move zeroes the moved-from key", "[encrypt][key_copy]")
{
    key_copy source{filled(std::byte{0x5a})};

    key_copy moved{std::move(source)};

    CHECK(moved.bytes == filled(std::byte{0x5a}));
    CHECK(all_zero(source));
}

TEST_CASE("key_copy: a copy leaves the source intact", "[encrypt][key_copy]")
{
    key_copy source{filled(std::byte{0x5a})};

    key_copy copied{source};

    CHECK(copied.bytes == filled(std::byte{0x5a}));
    CHECK(source.bytes == filled(std::byte{0x5a}));
}

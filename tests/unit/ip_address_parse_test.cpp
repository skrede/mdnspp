#include "mdnspp/ip_address.h"
#include "mdnspp/mdns_error.h"

#include <catch2/catch_test_macros.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <system_error>
#include <initializer_list>

using mdnspp::ip_address;
using mdnspp::mdns_error;
using mdnspp::address_family;
using mdnspp::make_ip_address;

namespace {

ip_address expect_parsed(std::string_view text)
{
    std::error_code ec{1, std::generic_category()};
    const ip_address address = make_ip_address(text, ec);
    INFO(text);
    REQUIRE_FALSE(ec);
    return address;
}

void expect_rejected(std::string_view text, mdns_error expected)
{
    std::error_code ec;
    const ip_address address = make_ip_address(text, ec);
    INFO(text);
    CHECK(ec == make_error_code(expected));
    CHECK(address == ip_address{});
}

std::array<std::byte, 16> bytes_of(std::initializer_list<uint8_t> octets)
{
    std::array<std::byte, 16> bytes{};
    std::size_t i = 0;
    for(const uint8_t octet : octets)
        bytes[i++] = std::byte{octet};
    return bytes;
}

}

TEST_CASE("make_ip_address reads dotted-quad IPv4 into the first four bytes", "[ip_address][parse]")
{
    const ip_address address = expect_parsed("192.0.2.10");
    CHECK(address.family == address_family::ipv4);
    CHECK(address.bytes == bytes_of({192, 0, 2, 10}));
}

TEST_CASE("make_ip_address reads IPv6 text, keeping the IPv4-mapped form as IPv6", "[ip_address][parse]")
{
    const ip_address address = expect_parsed("2001:db8::1");
    CHECK(address.family == address_family::ipv6);
    CHECK(address.bytes == bytes_of({0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));

    const ip_address mapped = expect_parsed("::ffff:192.0.2.1");
    CHECK(mapped.family == address_family::ipv6);
    CHECK(mapped.bytes == bytes_of({0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1}));
}

TEST_CASE("make_ip_address accepts multicast and unspecified addresses", "[ip_address][parse]")
{
    CHECK(expect_parsed("224.0.0.251").is_multicast());
    CHECK(expect_parsed("ff02::fb").is_multicast());
    CHECK(expect_parsed("0.0.0.0") == ip_address{});
    CHECK(expect_parsed("::").family == address_family::ipv6);
}

TEST_CASE("make_ip_address reports text without a colon as an invalid IPv4 address", "[ip_address][parse]")
{
    for(const std::string_view text :
        {"", "192.0.2.256", "1.2.3", "192.168.001.010", "00.0.0.0", "not an address", "192.0.2.1%1"})
        expect_rejected(text, mdns_error::invalid_ipv4_address);
}

TEST_CASE("make_ip_address reports text with a colon, and any zone, as an invalid IPv6 address", "[ip_address][parse]")
{
    for(const std::string_view text :
        {"fe80::1%1", "fe80::1%eth0", "fe80::1%", "2001:db8::g", "::1::2", "::ffff:192.0.02.1", "::ffff:010.0.0.1"})
        expect_rejected(text, mdns_error::invalid_ipv6_address);
}

TEST_CASE("make_ip_address keeps zero octets and zero-padded IPv6 groups", "[ip_address][parse]")
{
    CHECK(expect_parsed("10.0.0.100").bytes == bytes_of({10, 0, 0, 100}));
    CHECK(expect_parsed("2001:0db8::0001") == expect_parsed("2001:db8::1"));
    CHECK(expect_parsed("64:ff9b::10.0.0.1").bytes
          == bytes_of({0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 10, 0, 0, 1}));
}

TEST_CASE("make_ip_address clears an error code left set by an earlier call", "[ip_address][parse]")
{
    std::error_code ec;
    make_ip_address("bogus", ec);
    REQUIRE(ec);
    make_ip_address("192.0.2.1", ec);
    CHECK_FALSE(ec);
}

TEST_CASE("the throwing make_ip_address returns the same value and throws the same code", "[ip_address][parse]")
{
    CHECK(make_ip_address("192.0.2.10") == expect_parsed("192.0.2.10"));
    CHECK(make_ip_address("2001:db8::1") == expect_parsed("2001:db8::1"));
    for(const std::string_view text : {"192.0.2.256", "fe80::1%eth0", ""})
    {
        std::error_code expected;
        make_ip_address(text, expected);
        INFO(text);
        try
        {
            make_ip_address(text);
            FAIL("no exception thrown");
        }
        catch(const std::system_error &error)
        {
            CHECK(error.code() == expected);
        }
    }
}

#include "mdnspp/detail/address_encode.h"
#include "mdnspp/detail/native_sockaddr.h"
#include "mdnspp/detail/validate_multicast.h"

#include "mdnspp/endpoint.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/mdns_error.h"

#include <catch2/catch_test_macros.hpp>

#include <dlfcn.h>

#include <atomic>
#include <string>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <system_error>

using mdnspp::endpoint;
using mdnspp::ip_address;
using mdnspp::mdns_error;
using mdnspp::make_ip_address;
using mdnspp::detail::encode_ipv6;
using mdnspp::detail::build_sockaddr;
using mdnspp::detail::validate_multicast_address;

namespace {

std::atomic<int32_t> lenient_calls{0};

std::string decimal_octets(std::string_view text)
{
    const std::size_t colon = text.rfind(':');
    const std::size_t prefix = colon == std::string_view::npos ? 0 : colon + 1;
    const std::string_view dotted = text.substr(prefix);
    if(dotted.find('.') == std::string_view::npos)
        return std::string{text};
    std::string out{text.substr(0, prefix)};
    for(std::size_t i = 0; i < dotted.size(); ++i)
    {
        const bool octet_start = out.size() == prefix || out.back() == '.';
        const bool padding = octet_start && dotted[i] == '0' && i + 1 < dotted.size() && dotted[i + 1] != '.';
        if(!padding)
            out += dotted[i];
    }
    return out;
}

}

// Defined in the executable, this replaces the C library's function for every call in this binary; it accepts
// zero-padded octets as the macOS function does and forwards the rest to the next definition.
extern "C" int inet_pton(int family, const char *text, void *out) noexcept
{
    using next_fn = int (*)(int, const char *, void *) noexcept;
    static const next_fn next = reinterpret_cast<next_fn>(::dlsym(RTLD_NEXT, "inet_pton"));
    lenient_calls.fetch_add(1);
    return next(family, decimal_octets(text).c_str(), out);
}

TEST_CASE("the replacement inet_pton reads padded octets and is the one the library calls", "[ip_address][parse]")
{
    in_addr direct{};
    REQUIRE(::inet_pton(AF_INET, "192.168.001.010", &direct) == 1);
    CHECK(ntohl(direct.s_addr) == 0xC0A8010Au);

    std::error_code ec;
    const int32_t before = lenient_calls.load();
    make_ip_address("192.168.1.10", ec);
    CHECK(lenient_calls.load() > before);
}

TEST_CASE("make_ip_address rejects a padded octet that the platform parser accepts", "[ip_address][parse]")
{
    for(const std::string_view text : {"192.168.001.010", "00.0.0.0", "::ffff:192.0.02.1", "::ffff:010.0.0.1"})
    {
        std::error_code ec;
        const ip_address address = make_ip_address(text, ec);
        INFO(text);
        CHECK(ec);
        CHECK(address == ip_address{});
    }
}

TEST_CASE("make_ip_address still accepts zero octets and zero-padded IPv6 groups", "[ip_address][parse]")
{
    for(const std::string_view text :
        {"192.168.1.10", "0.0.0.0", "10.0.0.100", "::ffff:192.0.2.1", "64:ff9b::10.0.0.1", "2001:0db8::0001"})
    {
        std::error_code ec;
        make_ip_address(text, ec);
        INFO(text);
        CHECK_FALSE(ec);
    }
}

TEST_CASE("an endpoint address with a padded octet does not build a sockaddr", "[ip_address][parse]")
{
    for(const std::string text : {"192.168.001.010", "::ffff:192.0.02.1"})
    {
        INFO(text);
        CHECK_FALSE(build_sockaddr(endpoint{.address = text, .port = 5353}).has_value());
    }
    CHECK(build_sockaddr(endpoint{.address = "192.168.1.10", .port = 5353}).has_value());
    CHECK(build_sockaddr(endpoint{.address = "::ffff:192.0.2.1", .port = 5353}).has_value());
}

TEST_CASE("a multicast group with a padded octet is rejected", "[ip_address][parse]")
{
    std::error_code ec;
    validate_multicast_address("224.0.0.051", ec);
    CHECK(ec == std::errc::invalid_argument);
    for(const std::string group : {"224.0.0.251", "ff02::fb"})
    {
        validate_multicast_address(group, ec);
        INFO(group);
        CHECK_FALSE(ec);
    }
}

TEST_CASE("encoding an IPv6 record with a padded embedded octet fails", "[ip_address][parse]")
{
    const auto padded = encode_ipv6("::ffff:192.0.2.01");
    REQUIRE_FALSE(padded.has_value());
    CHECK(padded.error() == mdns_error::invalid_ipv6_address);
    const auto plain = encode_ipv6("::ffff:192.0.2.1");
    REQUIRE(plain.has_value());
    CHECK(plain->size() == 16);
}

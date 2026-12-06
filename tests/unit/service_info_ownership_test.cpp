#include "mdnspp/service_info.h"

#include <catch2/catch_test_macros.hpp>

#include <optional>

using namespace mdnspp;

TEST_CASE("make without a hostname selects an external host without addresses", "[service_info][ownership]")
{
    auto info = service_info::make("MyApp", "_http._tcp", 8080);
    REQUIRE(info.has_value());
    REQUIRE(info->host_ownership == host_ownership::external);
    REQUIRE_FALSE(detail::owns_host(*info));
    REQUIRE_FALSE(info->auto_address);
    REQUIRE_FALSE(info->address_ipv4.has_value());
    REQUIRE_FALSE(info->address_ipv6.has_value());
}

TEST_CASE("make without a hostname ignores the address options", "[service_info][ownership]")
{
    auto info = service_info::make("MyApp", "_http._tcp", 8080,
                                   {.address_ipv4 = "192.168.1.10",
                                    .address_ipv6 = "fe80::1",
                                    .advertise_addresses = true});
    REQUIRE(info.has_value());
    REQUIRE(info->host_ownership == host_ownership::external);
    REQUIRE_FALSE(info->auto_address);
    REQUIRE_FALSE(info->address_ipv4.has_value());
    REQUIRE_FALSE(info->address_ipv6.has_value());
}

TEST_CASE("make with a hostname selects an owned host and keeps the address behavior", "[service_info][ownership]")
{
    auto info = service_info::make("MyApp", "_http._tcp", 8080,
                                   {.hostname = "h", .address_ipv4 = "192.168.1.10"});
    REQUIRE(info.has_value());
    REQUIRE(info->host_ownership == host_ownership::owned);
    REQUIRE(detail::owns_host(*info));
    REQUIRE(info->auto_address);
    REQUIRE(info->address_ipv4 == "192.168.1.10");
}

TEST_CASE("an aggregate-built service_info owns its host", "[service_info][ownership]")
{
    service_info info{
        .service_name = "MyApp._http._tcp.local.",
        .service_type = "_http._tcp.local.",
        .hostname = "myhost.local.",
        .port = 8080,
        .address_ipv4 = {},
        .address_ipv6 = {},
        .txt_records = {},
        .subtypes = {},
    };
    REQUIRE(info.host_ownership == host_ownership::owned);
    REQUIRE(detail::owns_host(info));
}

TEST_CASE("a designated initializer can mark the host external", "[service_info][ownership]")
{
    service_info info{
        .service_name = "MyApp._http._tcp.local.",
        .service_type = "_http._tcp.local.",
        .hostname = "myhost.local.",
        .port = 8080,
        .address_ipv4 = "192.168.1.10",
        .address_ipv6 = {},
        .txt_records = {},
        .subtypes = {},
        .host_ownership = mdnspp::host_ownership::external,
    };
    REQUIRE(info.host_ownership == host_ownership::external);
    REQUIRE_FALSE(detail::owns_host(info));
}

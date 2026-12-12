#ifndef HPP_GUARD_MDNSPP_SERVER_RATE_LIMIT_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_RATE_LIMIT_HELPERS_H

#include "enumeration_helpers.h"

#include "mdnspp/testing/test_clock.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string_view>

inline constexpr std::string_view instance_name = "MyService._http._tcp.local.";

inline void advance(std::chrono::milliseconds elapsed)
{
    mdnspp::testing::test_clock::advance(elapsed);
}

inline void ask(server_fixture &f, std::string_view name, dns_type type,
                mdnspp::response_mode mode = mdnspp::response_mode::multicast)
{
    f.inject(asker(), mdnspp::detail::build_dns_query(name, type, mode));
}

inline void ask_srv(server_fixture &f, mdnspp::response_mode mode = mdnspp::response_mode::multicast)
{
    ask(f, instance_name, dns_type::srv, mode);
}

inline void fire_delay(server_fixture &f)
{
    REQUIRE(f.server.delay_timer().has_pending());
    f.server.delay_timer().fire();
}

#endif

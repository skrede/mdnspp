#include "helpers.h"

#include "mdnspp/endpoint.h"

#include "mdnspp/detail/dns_wire.h"
#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/server_own_history.h"

#include "support/service_responses.h"

#include "mdnspp/testing/test_clock.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <variant>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

using history = announced_history<mdnspp::testing::test_clock>;

service_info on_port(uint16_t port)
{
    auto info = make_test_info();
    info.port = port;
    return info;
}

mdns_record_variant srv_of(uint16_t port)
{
    mdns_record_variant srv = record_srv{};
    const auto packet = test_support::build_dns_response(on_port(port), dns_type::srv, {});
    walk_dns_frame(std::span<const std::byte>(packet), endpoint{}, [&](mdns_record_variant rv)
    {
        if(std::holds_alternative<record_srv>(rv))
            srv = std::move(rv);
    });
    return srv;
}

void advance(std::chrono::seconds by)
{
    mdnspp::testing::test_clock::advance(by);
}

}

TEST_CASE("an announced identity is recognized and an unrecorded one is not", "[service_server][history]")
{
    mdnspp::testing::scoped_test_clock clock_scope;
    history announced;
    announced.record(on_port(8080));

    CHECK(announced.recognizes(srv_of(8080)));
    CHECK_FALSE(announced.recognizes(srv_of(9090)));
}

TEST_CASE("an announced identity is forgotten after eleven seconds", "[service_server][history]")
{
    mdnspp::testing::scoped_test_clock clock_scope;
    history announced;
    announced.record(on_port(8080));
    advance(std::chrono::seconds(11));

    CHECK_FALSE(announced.recognizes(srv_of(8080)));
}

TEST_CASE("the ninth distinct identity evicts the first", "[service_server][history]")
{
    mdnspp::testing::scoped_test_clock clock_scope;
    history announced;
    for(uint16_t port = 1; port <= 9; ++port)
        announced.record(on_port(port));

    CHECK_FALSE(announced.recognizes(srv_of(1)));
    CHECK(announced.recognizes(srv_of(2)));
    CHECK(announced.recognizes(srv_of(9)));
}

TEST_CASE("recording an identity twice keeps one entry and refreshes its age", "[service_server][history]")
{
    mdnspp::testing::scoped_test_clock clock_scope;
    history announced;
    announced.record(on_port(8080));
    advance(std::chrono::seconds(6));
    announced.record(on_port(8080));
    advance(std::chrono::seconds(6));

    CHECK(announced.recognizes(srv_of(8080)));
}

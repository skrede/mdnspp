#include "fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>
#include <system_error>

using namespace mdnspp;

namespace {

constexpr std::size_t probe_packets = 3;

service_options three_announcements()
{
    service_options opts;
    opts.announce_count = 3;
    opts.respond_to_meta_queries = false;
    return opts;
}

void check_announcements(server_fixture &f)
{
    REQUIRE(f.sent().size() == probe_packets + 3);
    for(std::size_t i = probe_packets; i < f.sent().size(); ++i)
    {
        REQUIRE(f.sent()[i].data.size() >= 4);
        REQUIRE(flags_of(f.sent()[i]) == 0x8400);
        REQUIRE(f.sent()[i].dest == mdns_group());
    }
}

}

SCENARIO("announcement burst sends announce_count announcements", "[service_server][announcing]")
{
    GIVEN("a service_server with announce_count=3")
    {
        server_fixture f{make_test_info(), three_announcements()};

        WHEN("probing completes and announcements are sent")
        {
            f.start();
            f.finish_probing();
            // The first announcement goes out without a timer fire.
            REQUIRE(f.sent().size() == probe_packets + 1);
            mdnspp::testing::test_clock::advance(std::chrono::seconds{1});
            f.fire();
            REQUIRE(f.sent().size() == probe_packets + 2);
            mdnspp::testing::test_clock::advance(std::chrono::seconds{1});
            f.fire();

            THEN("3 announcements were sent total")
            {
                check_announcements(f);
            }
        }
    }
}

SCENARIO("an invalid IPv4 address text is reported by make_ip_address before it reaches a server",
         "[service_server][on_error][address_encoding]")
{
    GIVEN("the IPv4 address text 999.1.2.3")
    {
        std::error_code ec;
        make_ip_address("999.1.2.3", ec);

        THEN("make_ip_address reports invalid_ipv4_address")
        {
            REQUIRE(ec == make_error_code(mdnspp::mdns_error::invalid_ipv4_address));
        }
    }
}

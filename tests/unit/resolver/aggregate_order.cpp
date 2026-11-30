#include "every_order.h"

#include "support/response_packets.h"

#include "mdnspp/records.h"
#include "mdnspp/resolved_service.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstdint>
#include <variant>

namespace {

using namespace mdnspp;
using namespace mdnspp::test_support;

using entries = std::vector<service_txt>;

const char *const type = "_http._tcp.local";
const char *const alpha = "Alpha._http._tcp.local";
const char *const beta = "Beta._http._tcp.local";

record_srv with_priority(record_srv srv, uint16_t priority)
{
    srv.priority = priority;
    return srv;
}

}

TEST_CASE("one instance's records give the same service in every order", "[resolver_aggregate]")
{
    auto result = resolved_in_every_order({ptr_record(type, alpha, 4500), srv_record(alpha, "host.local", 80, 120),
                                           txt_record(alpha, {{"a", "1"}, {"b", "2"}}, 4500),
                                           a_record("host.local", "192.0.2.10", 120),
                                           aaaa_record("host.local", "2001:db8::10", 120)},
                                          120);

    REQUIRE(result.size() == 1);
    CHECK(result[0].instance_name == alpha);
    CHECK(result[0].hostname == "host.local");
    CHECK(result[0].port == 80);
    CHECK(result[0].txt_entries == entries{{"a", "1"}, {"b", "2"}});
    CHECK(result[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(result[0].ipv6_addresses == std::vector<std::string>{"2001:db8::10"});
    CHECK(result[0].wire_ttl == 120);
}

TEST_CASE("the anchor SRV decides hostname and port in every order", "[resolver_aggregate]")
{
    auto result = resolved_in_every_order(
        {ptr_record(type, alpha, 4500), srv_record(alpha, "host-a.local", 80, 120),
         with_priority(srv_record(alpha, "host-b.local", 81, 120), 1), a_record("host-a.local", "192.0.2.1", 120),
         a_record("host-b.local", "192.0.2.2", 120)},
        120);

    REQUIRE(result.size() == 1);
    CHECK(result[0].hostname == "host-a.local");
    CHECK(result[0].port == 80);
    CHECK(result[0].ipv4_addresses == std::vector<std::string>{"192.0.2.1"});
}

TEST_CASE("two TXT variants resolve to one whole record in every order", "[resolver_aggregate]")
{
    auto result = resolved_in_every_order({ptr_record(type, alpha, 4500), srv_record(alpha, "host.local", 80, 120),
                                           txt_record(alpha, {{"a", "9"}, {"c", "3"}}, 4500),
                                           txt_record(alpha, {{"a", "1"}, {"b", "2"}}, 4500)},
                                          24);

    REQUIRE(result.size() == 1);
    CHECK(result[0].txt_entries == entries{{"a", "1"}, {"b", "2"}});
}

TEST_CASE("TXT keys of one record compare without regard to case", "[resolver_aggregate]")
{
    auto result = resolved_in_every_order({ptr_record(type, alpha, 4500), srv_record(alpha, "host.local", 80, 120),
                                           txt_record(alpha, {{"Version", "1"}, {"version", "2"}, {"other", "x"}}, 4500)},
                                          6);

    REQUIRE(result.size() == 1);
    CHECK(result[0].txt_entries == entries{{"Version", "1"}, {"other", "x"}});
}

TEST_CASE("two instances come back sorted by instance name in every order", "[resolver_aggregate]")
{
    auto result = resolved_in_every_order(
        {ptr_record(type, beta, 4500), ptr_record(type, alpha, 4500), srv_record(beta, "beta.local", 81, 120),
         srv_record(alpha, "alpha.local", 80, 120), a_record("beta.local", "192.0.2.2", 120),
         a_record("alpha.local", "192.0.2.1", 120), txt_record(alpha, {{"k", "v"}}, 4500)},
        200);

    REQUIRE(result.size() == 2);
    CHECK(result[0].instance_name == alpha);
    CHECK(result[1].instance_name == beta);
    CHECK(result[0].ipv4_addresses == std::vector<std::string>{"192.0.2.1"});
    CHECK(result[1].ipv4_addresses == std::vector<std::string>{"192.0.2.2"});
}

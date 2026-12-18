#include "every_order.h"

#include "discovery/fixture.h"

#include "support/response_packets.h"

#include "mdnspp/records.h"
#include "mdnspp/resolved_service.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>

namespace {

using namespace mdnspp;
using namespace mdnspp::test_support;

const char *const type = "_http._tcp.local";
const char *const alpha = "Alpha._http._tcp.local";

template <typename Record>
Record goodbye(Record record)
{
    record.ttl = 0;
    return record;
}

}

TEST_CASE("a PTR goodbye drops its instance in every order, also with the SRV in the set", "[resolver_goodbye]")
{
    auto result = resolved_in_every_order({ptr_record(type, alpha, 4500), goodbye(ptr_record(type, alpha, 4500)),
                                           srv_record(alpha, "host.local", 80, 120),
                                           a_record("host.local", "192.0.2.10", 120)},
                                          24);

    CHECK(result.empty());
}

TEST_CASE("an SRV goodbye leaves a partial instance in every order", "[resolver_goodbye]")
{
    auto result = resolved_in_every_order({ptr_record(type, alpha, 4500), goodbye(srv_record(alpha, "host.local", 80, 120)),
                                           srv_record(alpha, "host.local", 80, 120),
                                           a_record("host.local", "192.0.2.10", 120)},
                                          24);

    REQUIRE(result.size() == 1);
    CHECK(result[0].instance_name == alpha);
    CHECK(result[0].hostname.empty());
    CHECK(result[0].port == 0);
    CHECK(result[0].ipv4_addresses.empty());
}

TEST_CASE("an SRV without a PTR lists the instance in every order", "[resolver_goodbye]")
{
    auto result = resolved_in_every_order({srv_record(alpha, "host.local", 80, 120),
                                           a_record("host.local", "192.0.2.10", 120)},
                                          2);

    REQUIRE(result.size() == 1);
    CHECK(result[0].instance_name == alpha);
    CHECK(result[0].hostname == "host.local");
    CHECK(result[0].port == 80);
    CHECK(result[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
}

TEST_CASE("a goodbye that matches nothing changes nothing", "[resolver_goodbye]")
{
    auto result = resolved_in_every_order({ptr_record(type, alpha, 4500), srv_record(alpha, "host.local", 80, 120),
                                           a_record("host.local", "192.0.2.10", 120),
                                           goodbye(a_record("host.local", "192.0.2.99", 120))},
                                          24);

    REQUIRE(result.size() == 1);
    CHECK(result[0].hostname == "host.local");
    CHECK(result[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
}

TEST_CASE("an empty span and a lone address give no services", "[resolver_goodbye]")
{
    CHECK(aggregate(std::vector<mdns_record_variant>{}).empty());
    CHECK(aggregate(std::vector<mdns_record_variant>{a_record("host.local", "192.0.2.10", 120)}).empty());
}

TEST_CASE("a hand-built PTR with an explicit TTL of zero is a goodbye and lists nothing", "[resolver_goodbye]")
{
    record_ptr ptr;
    ptr.name = type;
    ptr.ptr_name = alpha;
    ptr.ttl = 0;

    CHECK(aggregate(std::vector<mdns_record_variant>{ptr}).empty());
}

TEST_CASE("a browse that collects a PTR response and then its goodbye completes without the instance",
          "[resolver_goodbye][browse]")
{
    discovery_fixture f;
    f.enqueue(make_full_service_response("Alpha._http._tcp.local.", "_http._tcp.local.", "alpha.local.", 80, 10, 0, 0,
                                         1));
    f.enqueue(response_packet({ptr_record("_http._tcp.local.", "Alpha._http._tcp.local.", 0)}));

    f.browse(record_into(f.browsed));
    f.fire_silence();

    check_completed(f.browsed);
    CHECK(f.browsed.results.empty());
}

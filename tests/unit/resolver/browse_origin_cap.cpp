#include "browse.h"

#include "mdnspp/records.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>

namespace {

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace browse_support;

const char *const flooder = "192.0.2.66";
const char *const newcomer = "192.0.2.7";
const char *const fresh = "Fresh._http._tcp.local";

std::string numbered(std::size_t i)
{
    return "I" + std::to_string(i) + "._http._tcp.local";
}

std::vector<std::byte> srv_packet(std::size_t first, std::size_t count)
{
    std::vector<mdns_record_variant> records;
    for(std::size_t i = first; i < first + count; ++i)
        records.push_back(srv_record(numbered(i), host, 80, 4500));
    return response_packet(records);
}

void flood(browse_rig &rig, const std::string &sender, std::size_t first, std::size_t count)
{
    for(std::size_t at = first; at < first + count; at += 100)
        rig.inject_from(sender, srv_packet(at, std::min<std::size_t>(100, first + count - at)));
}

std::vector<std::byte> fresh_instance_packet()
{
    return response_packet({ptr_record(http, fresh, 4500), srv_record(fresh, "fresh.local", 80, 4500),
                            txt_record(fresh, {{"k", "v"}}, 4500), a_record("fresh.local", "192.0.2.50", 4500)});
}

}

TEST_CASE("one sender cannot take more than 1024 of a browse's records", "[resolver_browse_origin_cap]")
{
    browse_rig rig;
    rig.browse();

    flood(rig, flooder, 0, 6000);

    CHECK(rig.sd.results().size() == 1024);
}

TEST_CASE("another sender's records are collected after one sender reached its share", "[resolver_browse_origin_cap]")
{
    browse_rig rig;
    rig.browse();
    flood(rig, flooder, 0, 6000);

    rig.inject_from(newcomer, fresh_instance_packet());
    rig.fire_silence();

    CHECK(rig.sd.results().size() == 1028);
    auto found = std::ranges::find(rig.services, dns_name{fresh}, &resolved_service::instance_name);
    REQUIRE(found != rig.services.end());
    CHECK(found->ipv4_addresses.size() == 1);
}

TEST_CASE("a record from a sender at its share does not restart the silence wait", "[resolver_browse_origin_cap]")
{
    browse_rig rig;
    rig.browse();
    flood(rig, flooder, 0, 1024);
    auto restarts = rig.sd.timer().cancel_count();

    flood(rig, flooder, 1024, 10);

    CHECK(rig.sd.results().size() == 1024);
    CHECK(rig.sd.timer().cancel_count() == restarts);
}

TEST_CASE("a browse stops collecting at its record cap over several senders", "[resolver_browse_origin_cap]")
{
    browse_rig rig;
    rig.browse();
    for(std::size_t sender = 0; sender < 5; ++sender)
        flood(rig, "192.0.2." + std::to_string(sender + 1), sender * 1000, 1000);
    CHECK(rig.sd.results().size() == 4096);

    auto restarts = rig.sd.timer().cancel_count();
    rig.inject_from("192.0.2.9", srv_packet(6000, 10));

    CHECK(rig.sd.results().size() == 4096);
    CHECK(rig.sd.timer().cancel_count() == restarts);
}

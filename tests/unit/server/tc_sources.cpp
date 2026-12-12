#include "fixture.h"
#include "query_helpers.h"

#include "support/tc_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <utility>

using namespace mdnspp;
using namespace mdnspp::testing;

using mdnspp::test_support::tc_packet_spec;
using mdnspp::test_support::build_tc_packet;

namespace {

std::vector<std::byte> orphan_continuation(bool truncated)
{
    record_ptr known;
    known.name = "_http._tcp.local.";
    known.ptr_name = "other._http._tcp.local.";
    known.ttl = 4500;
    known.rclass = dns_class::in;
    tc_packet_spec spec;
    spec.known_answers = {known};
    spec.truncated = truncated;
    return build_tc_packet(spec);
}

struct custom_port_server
{
    custom_port_server()
        : ex{}
        , server{ex, make_test_info(), {}, socket_options{.multicast_group = endpoint{"224.0.0.251", 5454}}}
    {
        server.async_start();
        advance_to_live(server);
        server.socket().clear_sent();
    }

    void truncated_query_from(const endpoint &sender)
    {
        server.socket().inject_receive(sender, make_tc_ptr_query("_http._tcp.local."));
    }

    const std::vector<sent_packet> &sent() const { return server.socket().sent_packets(); }

    mock_executor ex;
    basic_service_server<mock_policy> server;
};

}

TEST_CASE("a truncated query from another port is answered at once and not accumulated",
          "[service_server][tc][legacy_unicast]")
{
    live_server s;
    const endpoint sender{"192.0.2.20", 40000};
    s.inject(sender, make_tc_ptr_query("_http._tcp.local."));

    CHECK(sent_to(s.sent(), sender));
    CHECK_FALSE(s.server.tc_timer().has_pending());
}

TEST_CASE("a truncated query from another port is an ordinary query when legacy replies are off",
          "[service_server][tc][legacy_unicast]")
{
    service_options opts;
    opts.respond_to_legacy_unicast = false;
    server_fixture f{make_test_info(), std::move(opts)};
    f.go_live();
    f.clear_sent();
    const endpoint sender{"192.0.2.20", 40000};
    f.inject(sender, make_tc_ptr_query("_http._tcp.local."));

    CHECK_FALSE(f.server.tc_timer().has_pending());
    REQUIRE(f.server.delay_timer().has_pending());
    f.server.delay_timer().fire();
    CHECK(sent_to(f.sent(), mdns_group()));
}

TEST_CASE("a truncated query from port 5353 is legacy on a custom group port", "[service_server][tc][port]")
{
    custom_port_server rig;
    const endpoint sender{"192.0.2.20", 5353};
    rig.truncated_query_from(sender);

    CHECK(sent_to(rig.sent(), sender));
    CHECK_FALSE(rig.server.tc_timer().has_pending());
}

TEST_CASE("a truncated query from the group port is accumulated on a custom group port",
          "[service_server][tc][port]")
{
    custom_port_server rig;
    rig.truncated_query_from(endpoint{"192.0.2.20", 5454});

    CHECK(rig.server.tc_timer().has_pending());
    CHECK(rig.sent().empty());
}

TEST_CASE("a truncated packet without questions from an unknown source opens nothing",
          "[service_server][tc][accumulation]")
{
    live_server s;
    s.inject(endpoint{"192.0.2.20", 5353}, orphan_continuation(true));

    CHECK_FALSE(s.server.tc_timer().has_pending());
    CHECK_FALSE(s.server.delay_timer().has_pending());
    CHECK(s.sent().empty());
}

TEST_CASE("a final packet without questions from an unknown source is ignored",
          "[service_server][tc][accumulation]")
{
    live_server s;
    s.inject(endpoint{"192.0.2.20", 5353}, orphan_continuation(false));

    CHECK_FALSE(s.server.tc_timer().has_pending());
    CHECK_FALSE(s.server.delay_timer().has_pending());
    CHECK(s.sent().empty());
}

TEST_CASE("a truncated packet without questions from a pending source still joins it",
          "[service_server][tc][accumulation]")
{
    live_server s;
    const endpoint sender{"192.0.2.20", 5353};
    s.inject(sender, make_tc_ptr_query("_http._tcp.local."));
    s.inject(sender, orphan_continuation(true));

    CHECK(s.server.tc_timer().has_pending());
    CHECK(s.sent().empty());
}

#include "tc_helpers.h"
#include "query_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <string_view>
#include <initializer_list>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

using mdnspp::test_support::tc_question;

namespace {

service_options recording_continuation(endpoint &captured_sender, std::size_t &captured_count)
{
    service_options opts;
    opts.on_tc_continuation = [&captured_sender, &captured_count](const endpoint &sender, std::size_t count)
    {
        captured_sender = sender;
        captured_count = count;
    };
    return opts;
}

void continuation_sections(const endpoint &captured_sender, std::size_t captured_count, const endpoint &remote)
{
    THEN("on_tc_continuation was called with the correct sender")
    {
        REQUIRE(captured_sender.address == remote.address);
        REQUIRE(captured_sender.port == remote.port);
    }

    THEN("on_tc_continuation reports no continuation packets for a single-packet sequence")
    {
        REQUIRE(captured_sender.address == remote.address);
        REQUIRE(captured_count == 0);
    }
}

}

SCENARIO("on_tc_continuation callback fires when TC timer expires",
         "[service_server][tc][callback]")
{
    GIVEN("a live service server with on_tc_continuation callback configured")
    {
        endpoint captured_sender;
        std::size_t captured_count = 0;
        server_fixture f{make_test_info(), recording_continuation(captured_sender, captured_count)};
        f.go_live();

        endpoint remote{"192.168.1.20", 5353};
        f.inject(remote, make_tc_ptr_query("_http._tcp.local."));
        REQUIRE(f.server.tc_timer().has_pending());

        WHEN("the TC wait timer fires")
        {
            f.server.tc_timer().fire();
            continuation_sections(captured_sender, captured_count, remote);
        }
    }
}

SCENARIO("TC timer is cancelled on stop()", "[service_server][tc][stop]")
{
    GIVEN("a live server with a pending TC wait")
    {
        server_fixture f;
        f.go_live();

        endpoint remote{"192.168.1.20", 5353};
        f.inject(remote, make_tc_ptr_query("_http._tcp.local."));
        REQUIRE(f.server.tc_timer().has_pending());

        WHEN("stop() is called")
        {
            f.stop();

            THEN("the tc_timer has been cancelled (no pending handler)")
            {
                REQUIRE_FALSE(f.server.tc_timer().has_pending());
            }
        }
    }
}

namespace {

mdnspp::test_support::tc_packet_spec continuation_with(bool truncated, std::initializer_list<std::string_view> targets)
{
    mdnspp::test_support::tc_packet_spec spec;
    spec.truncated = truncated;
    for(std::string_view target : targets)
        spec.known_answers.push_back(other_ptr(target));
    return spec;
}

}

TEST_CASE("on_tc_continuation counts the packets after the first once per sequence",
          "[service_server][tc][callback]")
{
    tc_server s;
    s.inject(asks({tc_question{"_http._tcp.local.", dns_type::ptr, false}}));
    s.inject(continuation_with(true, {"a._http._tcp.local.", "b._http._tcp.local."}));
    s.inject(continuation_with(true, {"c._http._tcp.local.", "d._http._tcp.local."}));
    CHECK(s.calls.queries.empty());
    s.inject(continuation_with(false, {"e._http._tcp.local."}));

    REQUIRE(s.calls.continuations.size() == 1);
    CHECK(s.calls.continuations[0].count == 3);
    REQUIRE(s.calls.queries.size() == 1);
    CHECK(s.calls.queries[0].type == dns_type::ptr);
    CHECK(s.calls.queries[0].mode == response_mode::multicast);
}

TEST_CASE("a sequence for a type this server does not offer fires no callback", "[service_server][tc][callback]")
{
    tc_server s;
    s.inject(asks({tc_question{"_ipp._tcp.local.", dns_type::ptr, false}}));
    s.inject(continuation_with(true, {"a._ipp._tcp.local.", "b._ipp._tcp.local."}));
    s.fire_tc();

    CHECK(s.calls.queries.empty());
    CHECK(s.calls.continuations.empty());
}

namespace {

bool sent_ptr_owned_by(const std::vector<sent_packet> &packets, std::string_view owner_part)
{
    for(const auto &sp : packets)
    {
        auto owned = [owner_part](const record_ptr &ptr) { return ptr.name.find(owner_part) != dns_name::npos; };
        if(contains_record_where<record_ptr>(sp.data, owned))
            return true;
    }
    return false;
}

service_info with_printer_subtype()
{
    auto info = make_test_info();
    info.subtypes = {"_printer"};
    return info;
}

}

TEST_CASE("on_tc_continuation fires just before on_query on both answer paths", "[service_server][tc][callback]")
{
    const std::vector<tc_callback> expected{tc_callback::continuation, tc_callback::query};
    tc_server s;
    s.inject(asks({tc_question{"_http._tcp.local.", dns_type::ptr, false}}));

    SECTION("the deadline path")
    {
        s.fire_tc();
        CHECK(s.calls.order == expected);
    }

    SECTION("the final-packet path")
    {
        s.inject(continuation_with(false, {}));
        CHECK(s.calls.order == expected);
    }
}

TEST_CASE("a truncated service type enumeration is answered without either callback",
          "[service_server][tc][callback]")
{
    tc_server s;
    s.inject(asks({tc_question{"_services._dns-sd._udp.local.", dns_type::ptr, false}}));
    s.fire_tc();
    s.fire_delay();

    CHECK(s.calls.order.empty());
    CHECK(sent_ptr_owned_by(s.sent(), "_services._dns-sd._udp"));
}

TEST_CASE("a truncated subtype query is answered without either callback", "[service_server][tc][callback]")
{
    tc_server s{with_printer_subtype()};
    s.inject(asks({tc_question{"_printer._sub._http._tcp.local.", dns_type::ptr, false}}));
    s.fire_tc();
    s.fire_delay();

    CHECK(s.calls.order.empty());
    CHECK(sent_ptr_owned_by(s.sent(), "_printer._sub._http._tcp"));
}

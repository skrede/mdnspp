#include "tc_helpers.h"
#include "query_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::testing;

using mdnspp::test_support::tc_question;
using mdnspp::test_support::tc_packet_spec;

namespace {

const char *const instance = "MyService._http._tcp.local.";

bool any_record(const std::vector<sent_packet> &packets, dns_type type)
{
    return std::ranges::any_of(packets, [type](const sent_packet &p)
    {
        return type == dns_type::srv ? contains_record<record_srv>(p.data) : contains_record<record_ptr>(p.data);
    });
}

tc_packet_spec srv_question(bool truncated, bool qu = false)
{
    auto spec = asks({tc_question{instance, dns_type::srv, qu}});
    spec.truncated = truncated;
    return spec;
}

tc_packet_spec final_packet()
{
    tc_packet_spec spec;
    spec.truncated = false;
    return spec;
}

tc_packet_spec final_with_known_answer(const record_srv &srv)
{
    auto spec = final_packet();
    spec.known_answers = {srv};
    return spec;
}

}

TEST_CASE("a final packet answers a pending unique-record sequence at once", "[service_server][tc][final]")
{
    tc_server s;
    s.inject(srv_question(true));
    s.inject(final_packet());

    CHECK(any_record(s.sent(), dns_type::srv));
    CHECK_FALSE(s.f.server.tc_timer().has_pending());
    REQUIRE(s.calls.continuations.size() == 1);
    CHECK(s.calls.continuations[0].count == 1);
    CHECK(s.calls.queries.size() == 1);
}

TEST_CASE("a final packet sends a pending shared-record sequence after the response delay",
          "[service_server][tc][final]")
{
    tc_server s;
    s.inject(asks({tc_question{"_http._tcp.local.", dns_type::ptr, false}}));
    s.inject(final_packet());

    CHECK(s.sent().empty());
    CHECK(s.f.server.delay_timer().has_pending());
    CHECK_FALSE(s.f.server.tc_timer().has_pending());

    s.fire_delay();
    CHECK(any_record(s.sent(), dns_type::ptr));
}

TEST_CASE("a final packet with a question joins the set and ends the sequence", "[service_server][tc][final]")
{
    tc_server s;
    s.inject(asks({tc_question{"_ipp._tcp.local.", dns_type::ptr, false}}));
    s.inject(srv_question(false));

    CHECK(any_record(s.sent(), dns_type::srv));
    CHECK_FALSE(s.f.server.tc_timer().has_pending());
    REQUIRE(s.calls.queries.size() == 1);
    CHECK(s.calls.queries[0].type == dns_type::srv);
    REQUIRE(s.calls.continuations.size() == 1);
    CHECK(s.calls.continuations[0].count == 1);
}

TEST_CASE("a final packet after the packet limit still ends the sequence", "[service_server][tc][final]")
{
    tc_server s;
    s.inject(srv_question(true));
    for(std::size_t i = 0; i < 16; ++i)
        s.inject(tc_packet_spec{});
    s.inject(final_with_known_answer(our_srv(4500)));

    CHECK(any_record(s.sent(), dns_type::srv));
    REQUIRE(s.calls.continuations.size() == 1);
    CHECK(s.calls.continuations[0].count == 17);
}

TEST_CASE("a final packet ends only its own source and leaves the timer for the others",
          "[service_server][tc][final]")
{
    tc_server s;
    const endpoint a{"192.0.2.20", 5353};
    const endpoint b{"192.0.2.21", 5353};
    s.inject(srv_question(true, true), a);
    s.inject(srv_question(true, true), b);
    s.inject(final_packet(), a);

    CHECK(sent_to(s.sent(), a));
    CHECK_FALSE(sent_to(s.sent(), b));
    CHECK(s.f.server.tc_timer().has_pending());

    s.fire_tc();
    CHECK(sent_to(s.sent(), b));
}

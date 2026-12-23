#include "tc_helpers.h"
#include "query_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::testing;

using mdnspp::test_support::filler_records;
using mdnspp::test_support::tc_question;

namespace {

const char *const instance = "MyService._http._tcp.local.";

bool any_srv(const std::vector<sent_packet> &packets)
{
    return std::ranges::any_of(packets, [](const sent_packet &p) { return contains_record<record_srv>(p.data); });
}

mdnspp::test_support::tc_packet_spec srv_question()
{
    return asks({tc_question{instance, dns_type::srv, false}});
}

mdnspp::test_support::tc_packet_spec continuation_carrying(std::vector<mdns_record_variant> records)
{
    mdnspp::test_support::tc_packet_spec spec;
    spec.known_answers = std::move(records);
    return spec;
}

}

TEST_CASE("our SRV past the known-answer limit still gets answered", "[service_server][tc][bounds]")
{
    tc_server s;
    auto first = srv_question();
    first.known_answers = filler_records(0, 128);
    s.inject(first);
    s.inject(continuation_carrying(filler_records(128, 128)));
    s.inject(continuation_carrying({our_srv(4500)}));
    s.fire_tc();

    CHECK(any_srv(s.sent()));
}

TEST_CASE("our SRV past the packet limit still gets answered", "[service_server][tc][bounds]")
{
    tc_server s;
    s.inject(srv_question());
    for(std::size_t i = 0; i < 15; ++i)
        s.inject(continuation_carrying({}));
    s.inject(continuation_carrying({our_srv(4500)}));
    s.fire_tc();

    CHECK(any_srv(s.sent()));
    REQUIRE(s.calls.continuations.size() == 1);
    CHECK(s.calls.continuations[0].count == 16);
}

#include "tc_helpers.h"
#include "query_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <variant>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::testing;

using mdnspp::test_support::tc_question;

namespace {

const char *const instance = "MyService._http._tcp.local.";

std::size_t count_ptrs(const std::vector<sent_packet> &packets)
{
    std::size_t total = 0;
    for(const auto &packet : packets)
    {
        for(const auto &rv : parse_response(packet.data))
        {
            if(std::holds_alternative<record_ptr>(rv))
                ++total;
        }
    }
    return total;
}

bool any_srv(const std::vector<sent_packet> &packets)
{
    return std::ranges::any_of(packets, [](const sent_packet &p) { return contains_record<record_srv>(p.data); });
}

mdnspp::test_support::tc_packet_spec srv_question(bool qu)
{
    return asks({tc_question{instance, dns_type::srv, qu}});
}

}

TEST_CASE("a truncated browse for a type this server does not offer gets no answer",
          "[service_server][tc][answers]")
{
    tc_server s;
    s.inject(asks({tc_question{"_ipp._tcp.local.", dns_type::ptr, false}}));
    s.fire_tc();

    CHECK(s.sent().empty());
    CHECK_FALSE(s.f.server.delay_timer().has_pending());
    CHECK(s.calls.queries.empty());
    CHECK(s.calls.continuations.empty());
}

TEST_CASE("a truncated SRV question is answered at once without a PTR", "[service_server][tc][answers]")
{
    tc_server s;
    s.inject(srv_question(false));
    s.fire_tc();

    CHECK_FALSE(s.f.server.delay_timer().has_pending());
    REQUIRE_FALSE(s.sent().empty());
    CHECK(any_srv(s.sent()));
    CHECK(count_ptrs(s.sent()) == 0);
}

TEST_CASE("a question carried only by a continuation is answered", "[service_server][tc][answers]")
{
    tc_server s;
    s.inject(asks({tc_question{"_ipp._tcp.local.", dns_type::ptr, false}}));
    s.inject(srv_question(false));
    s.fire_tc();

    CHECK(any_srv(s.sent()));
    CHECK(count_ptrs(s.sent()) == 0);
}

TEST_CASE("a sequence of QU questions is answered by unicast to the sender", "[service_server][tc][answers]")
{
    tc_server s;
    s.inject(srv_question(true));
    s.fire_tc();

    CHECK(sent_to(s.sent(), tc_sender()));
    CHECK_FALSE(sent_to(s.sent(), mdns_group()));
    REQUIRE(s.calls.queries.size() == 1);
    CHECK(s.calls.queries[0].mode == response_mode::unicast);
}

TEST_CASE("one QM question makes the sequence answer by multicast", "[service_server][tc][answers]")
{
    tc_server s;
    s.inject(srv_question(true));
    s.inject(asks({tc_question{instance, dns_type::txt, false}}));
    s.fire_tc();

    CHECK(sent_to(s.sent(), mdns_group()));
    REQUIRE(s.calls.queries.size() == 1);
    CHECK(s.calls.queries[0].type == dns_type::any);
    CHECK(s.calls.queries[0].mode == response_mode::multicast);
}

TEST_CASE("our SRV as a known answer outside the Answer section does not suppress", "[service_server][tc][answers]")
{
    tc_server s;
    auto spec = srv_question(false);
    spec.known_answers = {our_srv(4500)};
    spec.answers_in_additional = true;
    s.inject(spec);
    s.fire_tc();

    CHECK(any_srv(s.sent()));
}

TEST_CASE("our SRV as a known answer of another class does not suppress", "[service_server][tc][answers]")
{
    tc_server s;
    auto spec = srv_question(false);
    spec.known_answers = {our_srv(4500)};
    spec.answer_class = 3;
    s.inject(spec);
    s.fire_tc();

    CHECK(any_srv(s.sent()));
}

TEST_CASE("our SRV in the Answer section with a high TTL suppresses the answer", "[service_server][tc][answers]")
{
    tc_server s;
    auto spec = srv_question(false);
    spec.known_answers = {our_srv(4500)};
    s.inject(spec);
    s.fire_tc();

    CHECK(s.sent().empty());
    REQUIRE(s.calls.continuations.size() == 1);
    CHECK(s.calls.continuations[0].count == 0);
    CHECK(s.calls.queries.size() == 1);
}

TEST_CASE("a question repeated across packets yields one copy of each record", "[service_server][tc][answers]")
{
    tc_server s;
    const auto browse = asks({tc_question{"_http._tcp.local.", dns_type::ptr, false}});
    s.inject(browse);
    s.inject(browse);
    s.fire_tc();
    s.fire_delay();

    CHECK(s.sent().size() == 1);
    CHECK(count_ptrs(s.sent()) == 1);
}

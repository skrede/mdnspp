#include "tc_helpers.h"

#include "mdnspp/detail/dns_query_tc.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::testing;

using mdnspp::test_support::tc_question;
using mdnspp::test_support::tc_packet_spec;

namespace {

const char *const our_instance = "MyService._http._tcp.local.";

std::vector<mdns_record_variant> other_ptrs(std::size_t first, std::size_t count)
{
    std::vector<mdns_record_variant> records;
    for(std::size_t i = first; i < first + count; ++i)
        records.push_back(other_ptr("other" + std::to_string(i) + "._http._tcp.local."));
    return records;
}

std::vector<mdns_record_variant> with_ours(std::vector<mdns_record_variant> records)
{
    records.push_back(other_ptr(our_instance));
    return records;
}

tc_packet_spec ptr_query(std::vector<mdns_record_variant> known_answers, bool truncated)
{
    auto spec = asks({tc_question{"_http._tcp.local.", dns_type::ptr, false}});
    spec.truncated = truncated;
    spec.known_answers = std::move(known_answers);
    return spec;
}

tc_packet_spec continuation(std::vector<mdns_record_variant> known_answers, bool truncated)
{
    tc_packet_spec spec;
    spec.truncated = truncated;
    spec.known_answers = std::move(known_answers);
    return spec;
}

bool answers_our_ptr(const std::vector<sent_packet> &sent)
{
    return std::ranges::any_of(sent, [](const sent_packet &p)
    {
        return contains_record_where<record_ptr>(p.data, [](const record_ptr &ptr)
        {
            return ptr.ptr_name == dns_name{our_instance};
        });
    });
}

}

TEST_CASE("a query whose hundredth known answer is our PTR gets no PTR answer", "[service_server][known_answer]")
{
    tc_server s;
    s.inject(ptr_query(with_ours(other_ptrs(0, 99)), false));
    s.fire_delay();

    CHECK(s.calls.queries.size() == 1);
    CHECK_FALSE(answers_our_ptr(s.sent()));
}

TEST_CASE("a query with a hundred known answers of other instances is answered", "[service_server][known_answer]")
{
    tc_server s;
    s.inject(ptr_query(other_ptrs(0, 100), false));
    s.fire_delay();

    CHECK(answers_our_ptr(s.sent()));
}

TEST_CASE("a three-packet sequence with our PTR in the last continuation gets no PTR answer",
          "[service_server][known_answer][tc]")
{
    tc_server s;
    s.inject(ptr_query(other_ptrs(0, 40), true));
    s.inject(continuation(other_ptrs(40, 40), true));
    s.inject(continuation(with_ours(other_ptrs(80, 19)), true));
    s.fire_tc();
    s.fire_delay();

    REQUIRE(s.calls.continuations.size() == 1);
    CHECK(s.calls.continuations[0].count == 2);
    CHECK_FALSE(answers_our_ptr(s.sent()));
}

TEST_CASE("a querier's split known-answer list with our PTR last gets no PTR answer",
          "[service_server][known_answer][tc]")
{
    tc_server s;
    auto packets = mdnspp::detail::build_dns_query_tc("_http._tcp.local.", dns_type::ptr,
                                                      with_ours(other_ptrs(0, 99)));
    REQUIRE(packets.size() >= 3);
    for(auto &packet : packets)
        s.f.inject(tc_sender(), std::move(packet));
    s.fire_delay();

    CHECK(s.calls.queries.size() == 1);
    CHECK_FALSE(answers_our_ptr(s.sent()));
}

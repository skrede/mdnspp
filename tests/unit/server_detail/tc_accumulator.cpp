#include "support/tc_packets.h"

#include "mdnspp/detail/tc_accumulator.h"

#include "mdnspp/testing/test_clock.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <string_view>

using namespace mdnspp;
using namespace std::chrono_literals;
using clock_type = mdnspp::testing::test_clock;
using accumulator_type = detail::tc_accumulator<clock_type>;

namespace {

struct clock_guard
{
    clock_guard() { clock_type::reset(); }
    ~clock_guard() { clock_type::reset(); }
};

constexpr auto tc_wait = std::chrono::milliseconds{500};

endpoint src_n(uint16_t n)
{
    return endpoint{.address = "10.0.0." + std::to_string(n), .port = 5353};
}

std::vector<std::byte> question_packet(std::string_view name)
{
    test_support::tc_packet_spec spec{};
    spec.questions = {{name, dns_type::ptr, false}};
    return test_support::build_tc_packet(spec);
}

void check_single_drain(accumulator_type &acc, const endpoint &source)
{
    auto expired = acc.take_expired(clock_type::now());
    REQUIRE(expired.size() == 1);
    CHECK(expired[0].first == source);
    CHECK(expired[0].second.question_count() == 1);
}

}

TEST_CASE("a session is drained and erased at its deadline, not before", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;
    CHECK(acc.take_expired(clock_type::now()).empty());
    CHECK_FALSE(acc.next_deadline().has_value());

    REQUIRE(acc.open(src_n(1), question_packet("a.local."), tc_wait));
    CHECK(acc.take_expired(clock_type::now()).empty());
    REQUIRE(acc.next_deadline().has_value());
    CHECK(*acc.next_deadline() == clock_type::now() + tc_wait);

    clock_type::advance(tc_wait);
    check_single_drain(acc, src_n(1));
    CHECK(acc.empty());
    CHECK_FALSE(acc.next_deadline().has_value());
}

TEST_CASE("a merged continuation joins the drained session", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;

    acc.open(src_n(1), question_packet("a.local."), tc_wait);
    REQUIRE(acc.merge(src_n(1), question_packet("b.local.")) == detail::tc_merge::retained);

    clock_type::advance(tc_wait);
    auto expired = acc.take_expired(clock_type::now());
    REQUIRE(expired.size() == 1);
    CHECK(expired[0].second.question_count() == 2);
    CHECK(expired[0].second.continuations() == 1);
}

TEST_CASE("each source keeps its own deadline", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;

    acc.open(src_n(1), question_packet("a.local."), tc_wait);
    clock_type::advance(300ms);
    acc.open(src_n(2), question_packet("b.local."), tc_wait);
    REQUIRE(acc.next_deadline().has_value());
    CHECK(*acc.next_deadline() == clock_type::time_point{} + 500ms);

    clock_type::advance(200ms);
    check_single_drain(acc, src_n(1));
    CHECK(acc.has_pending(src_n(2)));
    CHECK(*acc.next_deadline() == clock_type::time_point{} + 800ms);

    clock_type::advance(300ms);
    check_single_drain(acc, src_n(2));
    CHECK(acc.empty());
}

TEST_CASE("every due source is drained", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;

    acc.open(src_n(1), question_packet("a.local."), tc_wait);
    clock_type::advance(50ms);
    acc.open(src_n(2), question_packet("b.local."), tc_wait);

    clock_type::advance(tc_wait);
    CHECK(acc.take_expired(clock_type::now()).size() == 2);
    CHECK(acc.empty());
}

TEST_CASE("the source cap drops the oldest session to admit a new one", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;

    for(uint16_t i = 0; i < accumulator_type::max_pending_sources; ++i)
    {
        acc.open(src_n(i), question_packet("a.local."), tc_wait);
        clock_type::advance(1ms);
    }
    REQUIRE(acc.size() == accumulator_type::max_pending_sources);

    acc.open(src_n(200), question_packet("a.local."), tc_wait);
    CHECK(acc.size() == accumulator_type::max_pending_sources);
    CHECK_FALSE(acc.has_pending(src_n(0)));
    CHECK(acc.has_pending(src_n(200)));
}

TEST_CASE("clear removes every session and has_pending follows", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;

    CHECK_FALSE(acc.has_pending(src_n(1)));
    acc.open(src_n(1), question_packet("a.local."), tc_wait);
    CHECK(acc.has_pending(src_n(1)));
    CHECK_FALSE(acc.has_pending(src_n(2)));

    acc.clear();
    CHECK(acc.empty());
}

TEST_CASE("a packet without a question opens nothing and nothing pending takes no merge", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;

    CHECK_FALSE(acc.open(src_n(1), test_support::build_tc_packet(test_support::tc_packet_spec{}), tc_wait));
    CHECK(acc.merge(src_n(1), question_packet("a.local.")) == detail::tc_merge::none);
    CHECK(acc.empty());
    CHECK_FALSE(acc.next_deadline().has_value());
}

TEST_CASE("finish returns the session with the final packet counted and removes it", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;
    acc.open(src_n(1), question_packet("a.local."), tc_wait);
    acc.open(src_n(2), question_packet("b.local."), tc_wait);
    auto session = acc.finish(src_n(1), question_packet("c.local."));
    REQUIRE(session.has_value());
    CHECK(session->question_count() == 2);
    CHECK(session->continuations() == 1);
    CHECK_FALSE(acc.has_pending(src_n(1)));
    CHECK(acc.has_pending(src_n(2)));
}

TEST_CASE("finish for a source with nothing pending returns nothing and opens nothing", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;
    CHECK_FALSE(acc.finish(src_n(1), question_packet("a.local.")).has_value());
    CHECK(acc.empty());
}

TEST_CASE("finish on a full session returns it with the packet counted and not retained", "[server_tc_accumulator]")
{
    clock_guard cg;
    accumulator_type acc;
    acc.open(src_n(1), question_packet("a.local."), tc_wait);
    for(std::size_t i = 1; i < detail::tc_session::max_packets; ++i)
        acc.merge(src_n(1), question_packet("a.local."));
    test_support::tc_packet_spec last;
    last.known_answers = test_support::filler_records(0, 1);
    auto session = acc.finish(src_n(1), test_support::build_tc_packet(last));
    REQUIRE(session.has_value());
    CHECK(session->continuations() == detail::tc_session::max_packets);
    CHECK(session->known_answers().empty());
}

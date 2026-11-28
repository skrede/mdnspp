#include "support/tc_packets.h"

#include "mdnspp/detail/tc_accumulator.h"
#include "mdnspp/detail/mdns_options_validation.h"

#include "mdnspp/testing/test_clock.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>

using namespace mdnspp;
using namespace std::chrono_literals;
using clock_type = mdnspp::testing::test_clock;
using accumulator_type = detail::tc_accumulator<clock_type>;
using detail::tc_merge;

namespace {

struct clock_guard
{
    clock_guard() { clock_type::reset(); }
    ~clock_guard() { clock_type::reset(); }
};

endpoint src_n(uint16_t n)
{
    return endpoint{"10.0.0." + std::to_string(n), 5353};
}

clock_type::time_point at(std::chrono::milliseconds offset)
{
    return clock_type::time_point{} + offset;
}

std::vector<std::byte> question_packet()
{
    test_support::tc_packet_spec spec;
    spec.questions = {test_support::tc_question{"a.local.", dns_type::ptr, false}};
    return test_support::build_tc_packet(spec);
}

void open_at_now(accumulator_type &acc, uint16_t n, std::chrono::milliseconds wait)
{
    acc.open(src_n(n), question_packet(), wait);
}

}

TEST_CASE("merge tells apart nothing pending, retained and dropped", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    open_at_now(acc, 0, 400ms);

    CHECK(acc.merge(src_n(1), question_packet()) == tc_merge::none);
    for(std::size_t n = 1; n < detail::tc_session::max_packets; ++n)
        CHECK(acc.merge(src_n(0), question_packet()) == tc_merge::retained);
    CHECK(acc.merge(src_n(0), question_packet()) == tc_merge::dropped);
}

TEST_CASE("an extension moves the deadline to now plus the wait", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    open_at_now(acc, 0, 400ms);
    clock_type::advance(10ms);

    acc.extend(src_n(0), 400ms, 2000ms);
    CHECK(acc.next_deadline() == at(410ms));
}

TEST_CASE("an extension never moves a deadline earlier", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    open_at_now(acc, 0, 500ms);
    clock_type::advance(10ms);

    acc.extend(src_n(0), 400ms, 2000ms);
    CHECK(acc.next_deadline() == at(500ms));
}

TEST_CASE("a pending sequence extended past its old deadline stays pending until the new one", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    open_at_now(acc, 0, 400ms);
    clock_type::advance(100ms);
    acc.extend(src_n(0), 400ms, 2000ms);

    clock_type::advance(300ms);
    CHECK(acc.take_expired(clock_type::now()).empty());
    CHECK(acc.has_pending(src_n(0)));

    clock_type::advance(100ms);
    CHECK(acc.take_expired(clock_type::now()).size() == 1);
}

TEST_CASE("an extension for a source with nothing pending does nothing", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    acc.extend(src_n(9), 400ms, 2000ms);
    CHECK(acc.empty());

    open_at_now(acc, 0, 400ms);
    acc.extend(src_n(9), 400ms, 2000ms);
    CHECK(acc.size() == 1);
    CHECK(acc.next_deadline() == at(400ms));
}

TEST_CASE("the cap measured from the first packet clamps the extension", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    open_at_now(acc, 0, 400ms);
    clock_type::advance(900ms);

    acc.extend(src_n(0), 400ms, 1000ms);
    CHECK(acc.next_deadline() == at(1000ms));
}

TEST_CASE("an extension at the cap extends nothing and one millisecond before it reaches the cap",
          "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    open_at_now(acc, 0, 400ms);

    clock_type::advance(999ms);
    acc.extend(src_n(0), 400ms, 1000ms);
    CHECK(acc.next_deadline() == at(1000ms));

    clock_type::advance(1ms);
    acc.extend(src_n(0), 400ms, 1000ms);
    CHECK(acc.next_deadline() == at(1000ms));
}

TEST_CASE("elapsed time is rounded up to whole milliseconds", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    open_at_now(acc, 0, 400ms);
    clock_type::advance(999500us);

    acc.extend(src_n(0), 400ms, 1000ms);
    CHECK(acc.next_deadline() == at(400ms));
}

TEST_CASE("the largest cap extends normally without overflow", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    open_at_now(acc, 0, 400ms);
    clock_type::advance(100ms);

    acc.extend(src_n(0), 400ms, std::chrono::milliseconds::max());
    CHECK(acc.next_deadline() == at(500ms));
}

TEST_CASE("a wait at the option limit opens and extends at a late clock reading", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    clock_type::advance(std::chrono::hours{24 * 365 * 200});
    open_at_now(acc, 0, detail::tc_wait_limit);
    clock_type::advance(1ms);

    acc.extend(src_n(0), detail::tc_wait_limit, std::chrono::milliseconds::max());
    CHECK(acc.next_deadline() == clock_type::now() + detail::tc_wait_limit);
}

TEST_CASE("an extended oldest sequence is still evicted first", "[server_tc_extension]")
{
    clock_guard cg;
    accumulator_type acc;
    open_at_now(acc, 0, 100ms);
    clock_type::advance(10ms);
    for(uint16_t n = 1; n < accumulator_type::max_pending_sources; ++n)
        open_at_now(acc, n, 300ms);
    acc.extend(src_n(0), 1500ms, 2000ms);
    REQUIRE(acc.next_deadline() == at(310ms));

    open_at_now(acc, 100, 300ms);
    CHECK_FALSE(acc.has_pending(src_n(0)));
    CHECK(acc.size() == accumulator_type::max_pending_sources);
}

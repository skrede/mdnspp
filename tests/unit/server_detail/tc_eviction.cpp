#include "support/tc_packets.h"

#include "mdnspp/detail/tc_accumulator.h"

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

namespace {

struct clock_guard
{
    clock_guard() { clock_type::reset(); }
    ~clock_guard() { clock_type::reset(); }
};

endpoint src_n(uint16_t n)
{
    return endpoint{.address = "10.0.0." + std::to_string(n), .port = 5353};
}

std::vector<std::byte> question_packet()
{
    test_support::tc_packet_spec spec{};
    spec.questions = {{"a.local.", dns_type::ptr, false}};
    return test_support::build_tc_packet(spec);
}

void open_sources(accumulator_type &acc, uint16_t first, uint16_t count, std::chrono::milliseconds wait)
{
    for(uint16_t n = first; n < first + count; ++n)
        acc.open(src_n(n), question_packet(), wait);
}

std::vector<uint16_t> drained_sources(accumulator_type &acc)
{
    std::vector<uint16_t> order;
    for(const auto &[source, session] : acc.take_expired(clock_type::now()))
        order.push_back(static_cast<uint16_t>(std::stoi(source.address.substr(7))));
    return order;
}

}

TEST_CASE("a full table evicts the oldest first packet, not the earliest deadline", "[server_tc_eviction]")
{
    clock_guard cg;
    accumulator_type acc;

    open_sources(acc, 0, 1, 500ms);
    clock_type::advance(10ms);
    open_sources(acc, 1, 1, 100ms);
    clock_type::advance(10ms);
    open_sources(acc, 2, 62, 300ms);
    REQUIRE(acc.size() == accumulator_type::max_pending_sources);

    open_sources(acc, 100, 1, 300ms);
    CHECK(acc.size() == accumulator_type::max_pending_sources);
    CHECK_FALSE(acc.has_pending(src_n(0)));
    CHECK(acc.has_pending(src_n(1)));
}

TEST_CASE("sources opened at the same instant are evicted in opening order", "[server_tc_eviction]")
{
    clock_guard cg;
    accumulator_type acc;

    open_sources(acc, 0, 1, 500ms);
    open_sources(acc, 1, 1, 100ms);
    open_sources(acc, 2, 62, 300ms);

    open_sources(acc, 100, 1, 300ms);
    CHECK_FALSE(acc.has_pending(src_n(0)));
    CHECK(acc.has_pending(src_n(1)));

    open_sources(acc, 101, 1, 300ms);
    CHECK_FALSE(acc.has_pending(src_n(1)));
    CHECK(acc.has_pending(src_n(2)));
}

TEST_CASE("due sequences drain in deadline order", "[server_tc_eviction]")
{
    clock_guard cg;
    accumulator_type acc;

    open_sources(acc, 1, 1, 300ms);
    open_sources(acc, 2, 1, 100ms);
    open_sources(acc, 3, 1, 200ms);
    clock_type::advance(300ms);

    CHECK(drained_sources(acc) == std::vector<uint16_t>{2, 3, 1});
}

TEST_CASE("sequences with equal deadlines drain in opening order", "[server_tc_eviction]")
{
    clock_guard cg;
    accumulator_type acc;

    const std::vector<uint16_t> opening{7, 3, 9, 5};
    for(uint16_t n : opening)
        open_sources(acc, n, 1, 300ms);
    clock_type::advance(300ms);

    CHECK(drained_sources(acc) == opening);
}

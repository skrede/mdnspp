#include "tc_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <cstdint>

using namespace mdnspp;
using namespace std::chrono_literals;

TEST_CASE("each truncated-query source is answered at its own deadline on the test clock", "[inproc][rfc][tc]")
{
    tc_timing_rig rig{tc_timing_opts()};
    const auto query = truncated_ptr_query();

    rig.send(0, query);
    rig.h.advance(100ms);
    rig.send(1, query);

    rig.h.advance(299ms);
    CHECK(rig.log.arrivals.empty());

    rig.h.advance(1ms);
    REQUIRE(rig.log.arrivals.size() == 1);
    CHECK(rig.log.arrivals[0].sender == rig.source(0));
    CHECK(rig.log.arrivals[0].at == 400ms);

    rig.h.advance(99ms);
    CHECK(rig.log.arrivals.size() == 1);

    rig.h.advance(1ms);
    REQUIRE(rig.log.arrivals.size() == 2);
    CHECK(rig.log.arrivals[1].sender == rig.source(1));
    CHECK(rig.log.arrivals[1].at == 500ms);
}

namespace {

std::vector<std::byte> empty_continuation()
{
    return mdnspp::test_support::build_tc_packet(mdnspp::test_support::tc_packet_spec{});
}

}

TEST_CASE("a continuation without questions or known answers moves the deadline after itself",
          "[inproc][rfc][tc]")
{
    tc_timing_rig rig{tc_timing_opts()};

    rig.send(0, truncated_ptr_query());
    rig.h.advance(300ms);
    rig.send(0, empty_continuation());

    rig.h.advance(399ms);
    CHECK(rig.log.arrivals.empty());

    rig.h.advance(1ms);
    REQUIRE(rig.log.arrivals.size() == 1);
    CHECK(rig.log.arrivals[0].at == 700ms);
    CHECK(rig.log.arrivals[0].continuations == 1);
}

TEST_CASE("a continuation that the sequence does not retain does not extend the delay", "[inproc][rfc][tc]")
{
    tc_timing_rig rig{tc_timing_opts()};

    rig.send(0, truncated_ptr_query());
    for(int32_t n = 0; n < 16; ++n)
    {
        rig.h.advance(10ms);
        rig.send(0, empty_continuation());
    }

    rig.h.advance(389ms);
    CHECK(rig.log.arrivals.empty());

    rig.h.advance(1ms);
    REQUIRE(rig.log.arrivals.size() == 1);
    CHECK(rig.log.arrivals[0].at == 550ms);
    CHECK(rig.log.arrivals[0].continuations == 16);
}

TEST_CASE("a continuation of one source does not move the deadline of another", "[inproc][rfc][tc]")
{
    tc_timing_rig rig{tc_timing_opts()};
    rig.send(0, truncated_ptr_query());
    rig.h.advance(100ms);
    rig.send(1, truncated_ptr_query());
    rig.h.advance(200ms);
    rig.send(0, empty_continuation());

    rig.h.advance(199ms);
    CHECK(rig.log.arrivals.empty());

    rig.h.advance(1ms);
    REQUIRE(rig.log.arrivals.size() == 1);
    CHECK(rig.log.arrivals[0].sender == rig.source(1));
    CHECK(rig.log.arrivals[0].at == 500ms);

    rig.h.advance(199ms);
    CHECK(rig.log.arrivals.size() == 1);

    rig.h.advance(1ms);
    REQUIRE(rig.log.arrivals.size() == 2);
    CHECK(rig.log.arrivals[1].sender == rig.source(0));
    CHECK(rig.log.arrivals[1].at == 700ms);
}

namespace {

mdns_options capped_timing_opts()
{
    mdns_options opts = tc_timing_opts();
    opts.tc_wait_cap = 1000ms;
    return opts;
}

}

TEST_CASE("an extension never ends beyond the cap measured from the first packet", "[inproc][rfc][tc]")
{
    tc_timing_rig rig{capped_timing_opts()};

    rig.send(0, truncated_ptr_query());
    for(int32_t n = 0; n < 3; ++n)
    {
        rig.h.advance(300ms);
        rig.send(0, empty_continuation());
    }

    rig.h.advance(99ms);
    CHECK(rig.log.arrivals.empty());

    rig.h.advance(1ms);
    REQUIRE(rig.log.arrivals.size() == 1);
    CHECK(rig.log.arrivals[0].at == 1000ms);
    CHECK(rig.log.arrivals[0].continuations == 3);
}

TEST_CASE("a continuous stream of continuations is answered once, at the cap", "[inproc][rfc][tc]")
{
    tc_timing_rig rig{capped_timing_opts()};

    rig.send(0, truncated_ptr_query());
    for(int32_t elapsed = 100; elapsed <= 10000; elapsed += 100)
    {
        rig.h.advance(100ms);
        if(elapsed % 300 == 0)
            rig.send(0, empty_continuation());
    }

    REQUIRE(rig.log.arrivals.size() == 1);
    CHECK(rig.log.arrivals[0].at == 1000ms);
}

namespace {

std::vector<std::byte> final_continuation()
{
    mdnspp::test_support::tc_packet_spec spec;
    spec.truncated = false;
    return mdnspp::test_support::build_tc_packet(spec);
}

}

TEST_CASE("a final packet answers the sequence at its own arrival, not at the deadline", "[inproc][rfc][tc]")
{
    tc_timing_rig rig{tc_timing_opts()};

    rig.send(0, truncated_ptr_query());
    rig.h.advance(100ms);
    rig.send(0, final_continuation());

    REQUIRE(rig.log.arrivals.size() == 1);
    CHECK(rig.log.arrivals[0].at == 100ms);
    CHECK(rig.log.arrivals[0].continuations == 1);

    rig.h.advance(400ms);
    CHECK(rig.log.arrivals.size() == 1);
}

TEST_CASE("a final packet after an extending continuation ends the sequence at its own arrival",
          "[inproc][rfc][tc]")
{
    tc_timing_rig rig{tc_timing_opts()};

    rig.send(0, truncated_ptr_query());
    rig.h.advance(300ms);
    rig.send(0, empty_continuation());
    rig.h.advance(50ms);
    rig.send(0, final_continuation());

    REQUIRE(rig.log.arrivals.size() == 1);
    CHECK(rig.log.arrivals[0].at == 350ms);
    CHECK(rig.log.arrivals[0].continuations == 2);
}

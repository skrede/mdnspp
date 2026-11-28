#include "tc_helpers.h"

#include <catch2/catch_test_macros.hpp>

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

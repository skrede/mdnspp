#include "fixture.h"
#include "query_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>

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

    THEN("on_tc_continuation reports no known answers for a question-only TC query")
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

#include "inproc_bus/helpers.h"

#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <vector>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

TEST_CASE("a server destroyed with its response delay pending ignores the aborted delay completion",
          "[timer][contract][server]")
{
    inproc_harness h;
    auto server = std::make_unique<inproc_server>(
        h.executor, make_service("Delayed._http._tcp.local.", "_http._tcp.local.", "delayed.local.", 8080));
    server->async_start();
    h.advance_to_live(*server);
    h.advance(past_multicast_limit);
    basic_querier<inproc_test_policy> querier = h.make_querier(query_options{.silence_timeout = 10s});
    querier.async_query("_http._tcp.local.", dns_type::ptr, [](std::error_code, std::vector<mdns_record_variant>) {});
    h.advance(120ms);
    REQUIRE(querier.results().empty());
    SECTION("the delayed answer arrives while the server lives")
    {
        h.advance(120ms);
        CHECK_FALSE(querier.results().empty());
    }
    SECTION("destroying the server ends the delay without touching it")
    {
        server.reset();
        h.executor.drain();
        CHECK(server == nullptr);
    }
}

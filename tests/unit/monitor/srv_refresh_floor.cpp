#include "srv_refresh_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstddef>

using namespace mdnspp;
using namespace std::chrono_literals;

TEST_CASE("srv refresh floor: an SRV with a TTL of four seconds is asked for a second apart", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    auto arrived = test_clock::now();
    learn_srv(f, 4);

    auto times = srv_query_times(f, 3900ms);

    CHECK(times == query_times{arrived + 3200ms});
}

TEST_CASE("srv refresh floor: fire points passed by one late tick send one query", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    learn_srv(f, 100);
    REQUIRE(srv_query_times(f, 79s).empty());
    std::size_t before = srv_queries(f);

    test_clock::advance(12s);
    f.fire();

    CHECK(srv_queries(f) - before == 1);
}

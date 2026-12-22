#include "srv_refresh_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

void check_a_second_apart(const std::vector<test_clock::time_point> &times)
{
    for(std::size_t i = 1; i < times.size(); ++i)
        CHECK(times[i] - times[i - 1] >= 1s);
}

}

TEST_CASE("ptr refresh floor: PTRs with TTLs of two seconds are asked for a second apart", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    learn(f, "first", 2);
    test_clock::advance(700ms);
    learn(f, "second", 2);

    auto times = ptr_query_times(f, http_type, 5s);

    CHECK(times.size() >= 2);
    check_a_second_apart(times);
}

TEST_CASE("ptr refresh floor: a type watched again right after a refresh waits a second", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    auto arrived = test_clock::now();
    learn(f, "web", 100);
    REQUIRE(ptr_query_times(f, http_type, 80s) == std::vector{arrived + 80s});

    f.mon.unwatch(http_type);
    f.mon.watch(http_type);
    f.ex.drain_posted();

    auto times = ptr_query_times(f, http_type, 19s);
    REQUIRE_FALSE(times.empty());
    CHECK(times.front() == arrived + 81s);
    check_a_second_apart(times);
}

TEST_CASE("ptr refresh floor: a refresh waits a second after a discovery query of its type", "[monitor][discover]")
{
    monitor_fixture f{mode_options(monitor_mode::discover), exact_options()};
    f.watch_and_start({http_type});
    learn(f, "web", 5);

    auto times = ptr_query_times(f, http_type, 30s);

    CHECK(times.size() >= 5);
    check_a_second_apart(times);
}

TEST_CASE("ptr refresh floor: a discovery query waits a second after a refresh of its type", "[monitor][discover]")
{
    monitor_fixture f{mode_options(monitor_mode::discover), exact_options()};
    f.watch_and_start({ftp_type});
    learn(f, "web", 10);
    f.run_scheduler_for(8500ms);

    f.mon.watch(http_type);
    f.ex.drain_posted();
    auto times = ptr_query_times(f, http_type, 5s);

    CHECK(times.size() >= 2);
    check_a_second_apart(times);
}

TEST_CASE("ptr refresh floor: a refresh waits a second after a reconfirm query of its type", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    learn_service(f, 100, 80);

    auto times = ptr_query_times(f, http_type, 83s);

    CHECK(times.size() >= 3);
    check_a_second_apart(times);
}

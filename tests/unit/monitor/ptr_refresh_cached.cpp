#include "ptr_refresh_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <utility>
#include <string_view>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using query_times = std::vector<test_clock::time_point>;

void watch(monitor_fixture &f, std::string_view type)
{
    f.mon.watch(type);
    f.ex.drain_posted();
}

void unwatch(monitor_fixture &f, std::string_view type)
{
    f.mon.unwatch(type);
    f.ex.drain_posted();
}

}

TEST_CASE("ptr refresh cached: a type watched again is refreshed from the arrival of its PTR", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    auto arrived = test_clock::now();
    learn(f, "web", 100);
    ptr_query_times(f, http_type, 30s);

    unwatch(f, http_type);
    watch(f, http_type);

    CHECK(f.mon.services().size() == 1);
    CHECK(ptr_query_times(f, http_type, 69s)
          == query_times{arrived + 80s, arrived + 85s, arrived + 90s, arrived + 95s});
}

TEST_CASE("ptr refresh cached: a type first watched after its PTR was heard is refreshed", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({ftp_type});
    auto arrived = test_clock::now();
    learn(f, "web", 100);
    ptr_query_times(f, http_type, 30s);

    watch(f, http_type);

    CHECK(f.mon.services().size() == 1);
    CHECK(ptr_query_times(f, http_type, 69s)
          == query_times{arrived + 80s, arrived + 85s, arrived + 90s, arrived + 95s});
}

TEST_CASE("ptr refresh cached: an answer to the refresh keeps a service that was watched again",
          "[monitor][ttl_refresh]")
{
    loss_log log;
    monitor_options opts = loss_options(log);
    opts.mode = monitor_mode::ttl_refresh;
    monitor_fixture f{std::move(opts), exact_options()};
    f.watch_and_start({http_type});
    learn(f, "web", 100);
    unwatch(f, http_type);
    check_single_loss(log, instance_of("web", http_type) + ".", loss_reason::unwatched);
    watch(f, http_type);

    REQUIRE(ptr_query_times(f, http_type, 81s).size() == 1);
    learn(f, "web", 100);
    ptr_query_times(f, http_type, 50s);

    CHECK(log.names.size() == 1);
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("ptr refresh cached: a PTR past its last threshold is asked for once, at once", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({ftp_type});
    learn(f, "web", 100);
    ptr_query_times(f, http_type, 97s);
    auto watched = test_clock::now();

    watch(f, http_type);
    CHECK(ptr_query_times(f, http_type, 1s) == query_times{watched});

    watch(f, http_type);
    CHECK(ptr_query_times(f, http_type, 1s).empty());
}

TEST_CASE("ptr refresh cached: a withdrawn PTR is not refreshed", "[monitor][ttl_refresh]")
{
    mdnspp::cache_options cache;
    cache.goodbye_grace = 60s;
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options(), std::move(cache)};
    f.watch_and_start({ftp_type});
    learn(f, "web", 100);
    ptr_query_times(f, http_type, 50s);
    learn(f, "web", 0);

    watch(f, http_type);

    CHECK(ptr_query_times(f, http_type, 49s).empty());
}

TEST_CASE("ptr refresh cached: observe mode asks for no cached PTR", "[monitor][observe]")
{
    monitor_fixture f{mode_options(monitor_mode::observe), exact_options()};
    f.watch_and_start({ftp_type});
    learn(f, "web", 100);

    watch(f, http_type);
    f.run_scheduler_for(99s);

    CHECK(f.socket().sent_packets().empty());
}

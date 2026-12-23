#include "srv_refresh_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <utility>
#include <string_view>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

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

TEST_CASE("srv refresh cached: a type watched again is refreshed from the arrival of its SRV", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    auto arrived = test_clock::now();
    learn_srv(f, 100);
    srv_query_times(f, 30s);

    unwatch(f, http_type);
    watch(f, http_type);

    CHECK(f.mon.services().size() == 1);
    CHECK(srv_query_times(f, 69s) == query_times{arrived + 80s, arrived + 85s, arrived + 90s, arrived + 95s});
}

TEST_CASE("srv refresh cached: a type first watched after its SRV was heard is refreshed", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({ftp_type});
    auto arrived = test_clock::now();
    learn_srv(f, 100);
    srv_query_times(f, 30s);

    watch(f, http_type);

    CHECK(f.mon.services().size() == 1);
    CHECK(srv_query_times(f, 69s) == query_times{arrived + 80s, arrived + 85s, arrived + 90s, arrived + 95s});
}

TEST_CASE("srv refresh cached: an SRV past its last threshold is asked for once, at once", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({ftp_type});
    learn_srv(f, 100);
    srv_query_times(f, 97s);
    auto watched = test_clock::now();

    watch(f, http_type);
    CHECK(srv_query_times(f, 1s) == query_times{watched});

    watch(f, http_type);
    CHECK(srv_query_times(f, 1s).empty());
}

TEST_CASE("srv refresh cached: an answer to the refresh keeps a service that was watched again unchanged",
          "[monitor][ttl_refresh]")
{
    std::size_t updates = 0;
    monitor_options opts = mode_options(monitor_mode::ttl_refresh);
    opts.on_updated = [&updates](const resolved_service &, update_event, dns_type) { ++updates; };
    monitor_fixture f{std::move(opts), exact_options()};
    f.watch_and_start({http_type});
    learn_srv(f, 100);
    unwatch(f, http_type);
    watch(f, http_type);

    REQUIRE(srv_query_times(f, 81s).size() == 1);
    learn_srv(f, 100);
    srv_query_times(f, 50s);

    CHECK(updates == 0);
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("srv refresh cached: observe mode asks for no cached SRV", "[monitor][observe]")
{
    monitor_fixture f{mode_options(monitor_mode::observe), exact_options()};
    f.watch_and_start({ftp_type});
    learn_srv(f, 100);

    watch(f, http_type);
    f.run_scheduler_for(99s);

    CHECK(srv_queries(f) == 0);
}

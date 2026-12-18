#include "ptr_refresh_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <cstddef>
#include <cstdint>

using namespace mdnspp;
using namespace std::chrono_literals;

TEST_CASE("ptr refresh scope: fifty PTRs that nobody answers cost queries at least a second apart",
          "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh)};
    f.watch_and_start({http_type});
    for(int32_t i = 0; i < 50; ++i)
        learn(f, "svc" + std::to_string(i), 120);

    auto times = ptr_query_times(f, http_type, 119s);

    CHECK(times.size() >= 4);
    CHECK(times.size() <= 12);
    for(std::size_t i = 1; i < times.size(); ++i)
        CHECK(times[i] - times[i - 1] >= 1s);
}

TEST_CASE("ptr refresh scope: only the type that is due is asked for", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh)};
    f.watch_and_start({http_type, ftp_type});
    learn(f, "web", 100);
    learn(f, "files", 1000, ftp_type);

    CHECK(ptr_query_times(f, http_type, 99s).size() >= 1);
    CHECK(ptr_queries_for(f, ftp_type) == 0);
}

TEST_CASE("ptr refresh scope: unwatching a type ends its refresh", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    learn(f, "web", 100);

    f.mon.unwatch(http_type);
    f.ex.drain_posted();

    CHECK(ptr_query_times(f, http_type, 99s).empty());
}

TEST_CASE("ptr refresh scope: a PTR goodbye ends the refresh of its instance", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    learn(f, "web", 4500);
    ptr_query_times(f, http_type, 10s);

    learn(f, "web", 0);

    CHECK(ptr_query_times(f, http_type, 3700s).empty());
    CHECK(f.mon.services().empty());
}

TEST_CASE("ptr refresh scope: observe mode sends no query at all", "[monitor][observe]")
{
    monitor_fixture f{mode_options(monitor_mode::observe), exact_options()};
    f.watch_and_start({http_type});
    learn(f, "web", 100);

    f.run_scheduler_for(99s);

    CHECK(f.socket().sent_packets().empty());
}

TEST_CASE("ptr refresh scope: no thresholds, no refresh", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), no_refresh_options()};
    f.watch_and_start({http_type});
    learn(f, "web", 100);

    f.run_scheduler_for(99s);

    CHECK(f.socket().sent_packets().empty());
}

TEST_CASE("ptr refresh scope: an instance of an unwatched type is never refreshed", "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    learn(f, "printer", 100, "_ipp._tcp.local");

    f.run_scheduler_for(99s);

    CHECK(f.socket().sent_packets().empty());
}

TEST_CASE("ptr refresh scope: an instance asked for by name under an unwatched type is not refreshed",
          "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    f.mon.query_service_instance("printer._ipp._tcp.local");
    f.ex.drain_posted();
    learn(f, "printer", 100, "_ipp._tcp.local");

    f.run_scheduler_for(99s);

    CHECK(ptr_queries_for(f, "_ipp._tcp.local") == 0);
}

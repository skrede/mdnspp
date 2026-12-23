#include "srv_refresh_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace std::chrono_literals;

namespace {

query_times refreshes_from(test_clock::time_point arrived)
{
    return {arrived + 80s, arrived + 85s, arrived + 90s, arrived + 95s};
}

void learn_host_records(monitor_fixture &f, uint16_t port, uint32_t srv_ttl)
{
    f.inject(response_packet({srv_record(web, "web.local", port, srv_ttl), txt_record(web, {}, 4500),
                              a_record("web.local", "10.0.0.7", 4500)}));
}

}

TEST_CASE("srv refresh adopted: an SRV that arrived before its PTR is refreshed from its arrival",
          "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    const auto arrived = test_clock::now();
    learn_host_records(f, 80, 100);
    test_clock::advance(500ms);

    f.inject(response_packet({ptr_record(http_type, web, 4500)}));

    CHECK(f.mon.services().size() == 1);
    CHECK(srv_query_times(f, 98s) == refreshes_from(arrived));
}

TEST_CASE("srv refresh adopted: an instance asked for by name with a cached SRV is refreshed from its arrival",
          "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({ftp_type});
    const auto arrived = test_clock::now();
    learn_host_records(f, 80, 100);
    srv_query_times(f, 30s);

    f.mon.query_service_instance(web);
    f.ex.drain_posted();

    CHECK(f.mon.services().size() == 1);
    CHECK(srv_query_times(f, 68s) == refreshes_from(arrived));
}

TEST_CASE("srv refresh adopted: a type watched again right after a cache flush refreshes the new SRV",
          "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    learn_srv(f, 100);
    srv_query_times(f, 90s);
    f.mon.unwatch(http_type);
    f.ex.drain_posted();
    const auto arrived = test_clock::now();
    learn_host_records(f, 81, 100);
    test_clock::advance(200ms);

    f.mon.watch(http_type);
    f.ex.drain_posted();

    CHECK(srv_query_times(f, 98s) == refreshes_from(arrived));
    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].port == 81);
}

TEST_CASE("srv refresh adopted: a record that changes nothing does not repeat the last refresh",
          "[monitor][ttl_refresh]")
{
    monitor_fixture f{mode_options(monitor_mode::ttl_refresh), exact_options()};
    f.watch_and_start({http_type});
    learn_srv(f, 100);
    REQUIRE(srv_query_times(f, 97s).size() == 4);

    f.inject(response_packet({txt_record(web, {}, 4500)}));

    CHECK(srv_query_times(f, 1s).empty());
}

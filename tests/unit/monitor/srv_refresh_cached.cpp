#include "ptr_refresh_helpers.h"

#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::test_support;
using namespace std::chrono_literals;

namespace {

using query_times = std::vector<test_clock::time_point>;

const std::string web = instance_of("web", http_type);

void learn_srv(monitor_fixture &f, uint32_t srv_ttl)
{
    f.inject(response_packet({ptr_record(http_type, web, 4500), srv_record(web, "web.local", 80, srv_ttl),
                              txt_record(web, {}, 4500), a_record("web.local", "10.0.0.7", 4500)}));
}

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

std::size_t srv_queries(monitor_fixture &f)
{
    std::size_t count = 0;
    for(const auto &packet : f.socket().sent_packets())
    {
        if(asks(decode_query(packet.data), web, dns_type::srv))
            ++count;
    }
    return count;
}

query_times srv_query_times(monitor_fixture &f, std::chrono::seconds total)
{
    query_times times;
    std::size_t before = srv_queries(f);
    auto end = test_clock::now() + total;
    for(std::size_t step = 0; step < 200000 && test_clock::now() < end && f.timer().has_pending(); ++step)
    {
        f.fire_after(f.timer().last_duration());
        std::size_t seen = srv_queries(f);
        times.insert(times.end(), seen - before, test_clock::now());
        before = seen;
    }
    return times;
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

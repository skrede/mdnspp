#include "fixture.h"

#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <utility>

namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

struct loss_times
{
    std::vector<test_clock::time_point> at;
};

mdnspp::monitor_options timed_options(mdnspp::monitor_mode mode, loss_times &log)
{
    mdnspp::monitor_options opts = mode_options(mode);
    opts.on_found = [](const mdnspp::resolved_service &) {};
    opts.on_lost = [&log](const mdnspp::resolved_service &, mdnspp::loss_reason) { log.at.push_back(test_clock::now()); };
    return opts;
}

mdnspp::mdns_options long_interval_options()
{
    mdnspp::mdns_options opts = no_refresh_options();
    opts.initial_interval = seconds{30};
    return opts;
}

std::vector<std::byte> short_lived_packet(uint32_t ttl)
{
    return make_ptr_packet("_http._tcp.local", "Sweep._http._tcp.local", "sweep.local", "7.8.9.0", ttl);
}

// Another host's PTR of the watched type every 500 ms, each of which rebuilds a refresh schedule.
void run_with_steady_traffic(monitor_fixture &f, seconds total)
{
    const milliseconds period{500};
    const auto packet = make_ptr_packet("_http._tcp.local", "Chatty._http._tcp.local", "chatty.local", "7.8.9.1", 4500);
    for(auto end = test_clock::now() + total; test_clock::now() < end;)
    {
        f.inject(packet);
        milliseconds left = period;
        while(f.timer().last_duration() <= left)
        {
            const milliseconds due = f.timer().last_duration();
            f.fire_after(due);
            left -= due;
        }
        test_clock::advance(left);
    }
}

void check_loss_within(const loss_times &log, test_clock::time_point injected, seconds ttl)
{
    REQUIRE(log.at.size() == 1);
    CHECK(log.at[0] >= injected + ttl);
    CHECK(log.at[0] <= injected + ttl + seconds{1});
}

}

TEST_CASE("sweep: the scheduler wakes within a second while a long query interval is pending",
          "[monitor][sweep]")
{
    monitor_fixture f{mode_options(mdnspp::monitor_mode::discover), long_interval_options()};
    f.watch_and_start({"_http._tcp.local"});

    f.fire_after(f.timer().last_duration());

    CHECK(f.timer().last_duration() <= milliseconds{1000});
}

TEST_CASE("sweep: on_lost follows an expiry by at most a second through the real scheduler tick",
          "[monitor][sweep]")
{
    loss_times log;
    monitor_fixture f{timed_options(mdnspp::monitor_mode::discover, log), long_interval_options()};
    f.watch_and_start({"_http._tcp.local"});
    f.fire_after(f.timer().last_duration());
    auto injected = test_clock::now();

    f.inject(short_lived_packet(3));
    f.run_scheduler_for(seconds{10});

    check_loss_within(log, injected, seconds{3});
}

TEST_CASE("sweep: an observe-mode monitor sweeps every second",
          "[monitor][sweep]")
{
    loss_times log;
    monitor_fixture f{timed_options(mdnspp::monitor_mode::observe, log), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});
    CHECK(f.timer().last_duration() == milliseconds{1000});
    auto injected = test_clock::now();

    f.inject(short_lived_packet(2));
    f.run_scheduler_for(seconds{10});

    check_loss_within(log, injected, seconds{2});
}

TEST_CASE("sweep: a ttl_refresh-mode monitor loses an expired service within a second",
          "[monitor][sweep]")
{
    loss_times log;
    monitor_fixture f{timed_options(mdnspp::monitor_mode::ttl_refresh, log), mdnspp::mdns_options{}};
    f.watch_and_start({"_http._tcp.local"});
    auto injected = test_clock::now();

    f.inject(short_lived_packet(3));
    f.run_scheduler_for(seconds{10});

    check_loss_within(log, injected, seconds{3});
}

TEST_CASE("sweep: a packet from another sender, built record by record, is swept on the same cadence",
          "[monitor][sweep]")
{
    using namespace mdnspp::test_support;
    loss_times log;
    monitor_fixture f{timed_options(mdnspp::monitor_mode::observe, log), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});
    auto injected = test_clock::now();

    f.inject_from(second_sender(), response_packet({
        ptr_record("_http._tcp.local", "Sweep._http._tcp.local", 2),
        srv_record("Sweep._http._tcp.local", "sweep.local", 8080, 2),
        txt_record("Sweep._http._tcp.local", {}, 2),
        a_record("sweep.local", "7.8.9.0", 2)}));
    f.run_scheduler_for(seconds{10});

    check_loss_within(log, injected, seconds{2});
}

TEST_CASE("sweep: steady traffic from another host does not postpone a loss", "[monitor][sweep]")
{
    for(const auto mode : {mdnspp::monitor_mode::ttl_refresh, mdnspp::monitor_mode::discover})
    {
        loss_times log;
        monitor_fixture f{timed_options(mode, log), mdnspp::mdns_options{}};
        f.watch_and_start({"_http._tcp.local"});
        const auto injected = test_clock::now();
        f.inject(short_lived_packet(20));

        run_with_steady_traffic(f, seconds{30});

        check_loss_within(log, injected, seconds{20});
    }
}

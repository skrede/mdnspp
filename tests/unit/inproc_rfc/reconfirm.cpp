#include "helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <utility>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

service_options stops_without_goodbye()
{
    service_options opts;
    opts.send_goodbye = false;
    opts.srv_ttl = 4s;
    return opts;
}

struct loss_record
{
    int32_t found;
    std::vector<loss_reason> reasons;
    std::vector<test_clock::time_point> at;

    loss_record()
        : found(0)
        , reasons()
        , at()
    {
    }
};

monitor_options record_losses(monitor_mode mode, loss_record &record)
{
    monitor_options opts;
    opts.mode = mode;
    opts.on_found = [&record](const resolved_service &) { ++record.found; };
    opts.on_lost = [&record](const resolved_service &, loss_reason reason)
    {
        record.reasons.push_back(reason);
        record.at.push_back(test_clock::now());
    };
    return opts;
}

struct crash_fixture
{
    inproc_harness h;
    loss_record record;
    live_server live;
    inproc_monitor monitor;

    explicit crash_fixture(monitor_mode mode, mdns_options monitor_opts = fast_scheduler_opts())
        : h{}
        , record{}
        , live{h, make_service("Crash._http._tcp.local.", "_http._tcp.local.", "crash.local.", 9400),
               stops_without_goodbye(), fast_response_opts()}
        , monitor{h.make_monitor(record_losses(mode, record), {}, std::move(monitor_opts))}
    {
    }

    void discover()
    {
        monitor.watch("_http._tcp.local.");
        monitor.async_start();
        monitor.query_service_type("_http._tcp.local.");
        h.executor.drain();
        h.advance(200ms);
        h.advance(10ms);
    }

    test_clock::time_point stop_server()
    {
        live.server.stop();
        h.executor.drain();
        return test_clock::now();
    }

    void advance_until_lost()
    {
        for(int32_t step = 0; step < 400 && record.reasons.empty(); ++step)
            h.advance(250ms);
    }
};

void check_lost_by_reconfirm(monitor_mode mode)
{
    crash_fixture f{mode};
    f.discover();
    REQUIRE(f.record.found == 1);

    auto stopped = f.stop_server();
    f.advance_until_lost();

    REQUIRE(f.record.reasons.size() == 1);
    CHECK(f.record.reasons[0] == loss_reason::timeout);
    auto elapsed = f.record.at[0] - stopped;
    INFO("lost " << std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count() << " ms after the stop");
    CHECK(elapsed <= 4s + 11s + 2s);
    CHECK(elapsed < 60s);
}

}

TEST_CASE("a server stopped without goodbye is lost after its SRV TTL and the reconfirm in ttl_refresh mode",
          "[inproc][rfc][reconfirm]")
{
    check_lost_by_reconfirm(monitor_mode::ttl_refresh);
}

TEST_CASE("a server stopped without goodbye is lost after its SRV TTL and the reconfirm in discover mode",
          "[inproc][rfc][reconfirm]")
{
    check_lost_by_reconfirm(monitor_mode::discover);
}

TEST_CASE("a refresh point less than a millisecond ahead does not stall the executor in ttl_refresh mode",
          "[inproc][rfc][reconfirm]")
{
    mdns_options monitor_opts = fast_scheduler_opts();
    monitor_opts.refresh_jitter_pct = 0.0;
    crash_fixture f{monitor_mode::ttl_refresh, std::move(monitor_opts)};
    f.discover();
    REQUIRE(f.record.found == 1);

    f.stop_server();
    test_clock::advance(500us);
    for(int32_t step = 0; step < 20000 && f.record.reasons.empty(); ++step)
        f.h.advance(1ms);

    REQUIRE(f.record.reasons.size() == 1);
    CHECK(f.record.reasons[0] == loss_reason::timeout);
}

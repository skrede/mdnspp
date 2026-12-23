#include "fixture.h"

#include "support/query_packets.h"
#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>

namespace {

mdnspp::monitor_options found_options(mdnspp::monitor_mode mode)
{
    mdnspp::monitor_options opts = mode_options(mode);
    opts.on_found = [](const mdnspp::resolved_service &) {};
    return opts;
}

mdnspp::mdns_options refresh_at_80(std::chrono::milliseconds initial_interval)
{
    mdnspp::mdns_options opts;
    opts.ttl_refresh_thresholds = {0.80};
    opts.refresh_jitter_pct = 0.0; // deterministic fire points
    opts.initial_interval = initial_interval;
    return opts;
}

mdnspp::mdns_options slow_backoff_refresh()
{
    mdnspp::mdns_options opts = refresh_at_80(std::chrono::milliseconds{200000});
    opts.max_interval = std::chrono::milliseconds{400000};
    return opts;
}

void schedule_erase_sections(monitor_fixture &f)
{
    SECTION("schedule is erased when the SRV record expires")
    {
        f.inject(make_ptr_packet("_http._tcp.local", "Gone._http._tcp.local", "gone.local", "10.0.0.9", /*ttl=*/1));
        CHECK(f.mon.refresh_schedule_count_for_test() == 1);

        test_clock::advance(std::chrono::seconds{2});
        f.mon.tick_expired_for_test();
        f.ex.drain_posted();
        CHECK(f.mon.refresh_schedule_count_for_test() == 0);
    }

    SECTION("schedule is erased on unwatch")
    {
        f.inject(make_ptr_packet("_http._tcp.local", "Unwatched._http._tcp.local", "unwatched.local", "10.0.0.10",
                                 /*ttl=*/100));
        CHECK(f.mon.refresh_schedule_count_for_test() == 1);

        f.mon.unwatch("_http._tcp.local");
        f.ex.drain_posted();
        CHECK(f.mon.refresh_schedule_count_for_test() == 0);
    }
}

}

TEST_CASE("ttl_refresh: refresh query sent at 80% threshold in ttl_refresh mode",
          "[monitor][ttl_refresh]")
{
    // The 100 s initial interval keeps backoff queries out of the refresh window.
    monitor_fixture f{found_options(mdnspp::monitor_mode::ttl_refresh),
                      refresh_at_80(std::chrono::milliseconds{100000})};
    f.watch_and_start({"_http._tcp.local"});

    constexpr uint32_t wire_ttl = 100;
    f.inject(make_ptr_packet("_http._tcp.local", "RefreshSvc._http._tcp.local", "refreshsvc.local", "1.1.1.1",
                             wire_ttl));
    f.socket().clear_sent();

    f.fire_after(std::chrono::milliseconds(80001));
    CHECK_FALSE(f.socket().sent_packets().empty());
}

TEST_CASE("ttl_refresh: a refresh point less than a millisecond ahead arms a one-millisecond wait",
          "[monitor][ttl_refresh]")
{
    monitor_fixture f{found_options(mdnspp::monitor_mode::ttl_refresh),
                      refresh_at_80(std::chrono::milliseconds{100000})};
    f.watch_and_start({"_http._tcp.local"});

    test_clock::advance(std::chrono::microseconds{500});
    f.inject(make_ptr_packet("_http._tcp.local", "Sub._http._tcp.local", "sub.local", "1.1.1.1", /*ttl=*/100));
    test_clock::advance(std::chrono::microseconds{79999500});
    f.fire();
    CHECK(f.timer().last_duration() == std::chrono::milliseconds{1});

    f.socket().clear_sent();
    f.fire_after(f.timer().last_duration());
    REQUIRE(f.socket().sent_packets().size() == 2);
    CHECK(static_cast<uint8_t>(f.socket().sent_packets()[0].data[5]) == 0x01);
    CHECK(static_cast<uint8_t>(f.socket().sent_packets()[1].data[5]) == 0x04);
}

TEST_CASE("per-watch scheduling: a TTL-refresh fire point asks only for the type of its instance",
          "[monitor][scheduler][per-watch]")
{
    monitor_fixture f{found_options(mdnspp::monitor_mode::discover), slow_backoff_refresh()};
    f.watch_and_start({"_http._tcp.local", "_ftp._tcp.local"});
    f.fire_after(std::chrono::milliseconds{120});
    CHECK(f.socket().sent_packets().size() == 2);

    // The 80% refresh point of a 100 s TTL (80 s) lies far before both watches' next backoff deadlines (200 s).
    f.inject(make_ptr_packet("_http._tcp.local", "Iso._http._tcp.local", "iso.local", "10.0.0.7", /*ttl=*/100));
    f.socket().clear_sent();
    f.fire_after(std::chrono::milliseconds{80001});

    REQUIRE(f.socket().sent_packets().size() == 2);
    auto ptr_query = mdnspp::test_support::decode_query(f.socket().sent_packets()[0].data);
    REQUIRE(ptr_query.questions.size() == 1);
    CHECK(mdnspp::test_support::asks(ptr_query, "_http._tcp.local", mdnspp::dns_type::ptr));
    CHECK_FALSE(mdnspp::test_support::asks(ptr_query, "_ftp._tcp.local", mdnspp::dns_type::ptr));

    const auto &data = f.socket().sent_packets()[1].data;
    REQUIRE(data.size() >= 12);
    // The multi-question instance refresh has qdcount == 4; a PTR query has 1.
    CHECK(static_cast<uint8_t>(data[5]) == 0x04);
}

TEST_CASE("refresh schedules are pruned on exhaustion and SRV expiry",
          "[monitor][scheduler][pruning]")
{
    monitor_fixture f{found_options(mdnspp::monitor_mode::ttl_refresh), slow_backoff_refresh()};
    f.watch_and_start({"_http._tcp.local"});

    SECTION("exhausted schedule is pruned after its last fire point")
    {
        f.inject(make_ptr_packet("_http._tcp.local", "Prune._http._tcp.local", "prune.local", "10.0.0.8", /*ttl=*/100));
        CHECK(f.mon.refresh_schedule_count_for_test() == 1);

        // Past the single 80% fire point but not past the 100 s TTL.
        f.fire_after(std::chrono::milliseconds{80001});
        CHECK(f.mon.refresh_schedule_count_for_test() == 0);
    }

    schedule_erase_sections(f);
}

TEST_CASE("refresh schedules are dropped when the PTR of an unresolved instance expires",
          "[monitor][scheduler][pruning]")
{
    using namespace mdnspp::test_support;
    monitor_fixture f{found_options(mdnspp::monitor_mode::ttl_refresh), slow_backoff_refresh()};
    f.watch_and_start({"_http._tcp.local"});

    f.inject(response_packet({ptr_record("_http._tcp.local", "Partial._http._tcp.local", 5),
                              srv_record("Partial._http._tcp.local", "partial.local", 8080, 4500)}));
    CHECK(f.mon.refresh_schedule_count_for_test() == 1);

    f.run_scheduler_for(std::chrono::seconds{7});
    CHECK(f.mon.refresh_schedule_count_for_test() == 0);
    CHECK(f.mon.services().empty());
}

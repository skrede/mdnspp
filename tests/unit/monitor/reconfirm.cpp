#include "reconfirm_helpers.h"

#include <catch2/catch_test_macros.hpp>

namespace {

struct reconfirm_run
{
    reconfirm_log log;
    std::vector<test_clock::time_point> sends;
    test_clock::time_point injected;
};

void run_expiry(monitor_fixture &f, reconfirm_run &run, std::string_view label, uint32_t srv_ttl)
{
    f.watch_and_start({"_http._tcp.local"});
    f.run_scheduler_for(seconds{1});
    f.inject(instance_packet(label, srv_ttl));
    f.socket().clear_sent();
    run.injected = test_clock::now();
    run.sends = record_sends(f, seconds{16});
}

void check_four_points(const reconfirm_run &run)
{
    REQUIRE(run.sends.size() == 4);
    CHECK(within(run.sends[0], run.injected, seconds{3}, seconds{4}));
    CHECK(within(run.sends[1], run.sends[0], seconds{1}, seconds{2}));
    CHECK(within(run.sends[2], run.sends[0], seconds{3}, seconds{4}));
    CHECK(within(run.sends[3], run.sends[0], seconds{7}, seconds{8}));
}

void check_lost_after_deadline(const reconfirm_run &run)
{
    CHECK(run.log.updates == std::vector<std::string>{"removed srv"});
    REQUIRE(run.log.losses.size() == 1);
    CHECK(run.log.reasons[0] == mdnspp::loss_reason::timeout);
    CHECK(within(run.log.losses[0], run.sends[0], seconds{10}, seconds{11}));
}

}

TEST_CASE("an SRV that expires by TTL starts a reconfirm that loses the instance ten seconds later",
          "[monitor][reconfirm]")
{
    reconfirm_run run;
    monitor_fixture f{reconfirm_options(mdnspp::monitor_mode::ttl_refresh, run.log), no_refresh_options(),
                      expiry_log(run.log)};
    run_expiry(f, run, "Alpha", 3);

    check_four_points(run);
    check_lost_after_deadline(run);
    REQUIRE(run.log.expired.size() == 2);
    CHECK(std::holds_alternative<mdnspp::record_srv>(run.log.expired[0].record));
    CHECK(std::holds_alternative<mdnspp::record_ptr>(run.log.expired[1].record));
    CHECK_FALSE(run.log.expired[1].goodbye);
    CHECK(f.mon.services().empty());
}

TEST_CASE("a reconfirm query does not list the disputed PTR as a known answer", "[monitor][reconfirm]")
{
    reconfirm_run run;
    monitor_fixture f{reconfirm_options(mdnspp::monitor_mode::ttl_refresh, run.log), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});
    f.inject(instance_packet("Beta", 4500));
    f.run_scheduler_for(seconds{1});
    f.inject(instance_packet("Alpha", 3));
    f.socket().clear_sent();
    run.injected = test_clock::now();
    run.sends = record_sends(f, seconds{6});

    REQUIRE_FALSE(f.socket().sent_packets().empty());
    for(const auto &packet : f.socket().sent_packets())
    {
        CHECK(answer_count(packet) == 1);
        CHECK(lists_instance(packet, "Beta"));
        CHECK_FALSE(lists_instance(packet, "Alpha"));
    }
}

TEST_CASE("reconfirm queries keep their spacing in discover mode with a long query interval",
          "[monitor][reconfirm]")
{
    reconfirm_run run;
    monitor_fixture f{reconfirm_options(mdnspp::monitor_mode::discover, run.log), long_interval_options()};
    run_expiry(f, run, "Alpha", 3);

    check_four_points(run);
    check_lost_after_deadline(run);
}

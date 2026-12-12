#include "reconfirm_helpers.h"

#include <catch2/catch_test_macros.hpp>

using namespace mdnspp::test_support;

namespace {

struct evicted_run
{
    reconfirm_log log;
    test_clock::time_point evicted_at;
};

mdnspp::cache_options capped_expiry(reconfirm_log &log)
{
    mdnspp::cache_options opts = expiry_log(log);
    opts.max_entries = 100;
    opts.max_entries_per_origin = 3;
    return opts;
}

void evict_the_srv(monitor_fixture &f, evicted_run &run)
{
    f.watch_and_start({"_http._tcp.local"});
    f.run_scheduler_for(seconds{1});
    f.inject(instance_packet("Alpha", 100));
    REQUIRE(f.mon.services().size() == 1);
    f.inject(response_packet({a_record("Alpha.local", "192.0.2.11", 4500, false)}));
    f.socket().clear_sent();
    run.evicted_at = test_clock::now();
}

void check_reconfirm_after_release(const evicted_run &run, const std::vector<test_clock::time_point> &sends,
                                   seconds latest_first)
{
    REQUIRE(sends.size() == 4);
    CHECK(within(sends[0], run.evicted_at, seconds{100}, latest_first));
    CHECK(within(sends[3], sends[0], seconds{7}, seconds{8}));
    CHECK(run.log.updates == std::vector<std::string>{"removed srv"});
    REQUIRE(run.log.losses.size() == 1);
    CHECK(run.log.reasons[0] == mdnspp::loss_reason::timeout);
    CHECK(within(run.log.losses[0], sends[0], seconds{10}, seconds{11}));
}

}

TEST_CASE("an SRV evicted from a visible instance starts a reconfirm when its hold ends and loses the instance "
          "ten seconds later", "[monitor][eviction][reconfirm]")
{
    evicted_run run;
    monitor_fixture f{reconfirm_options(mdnspp::monitor_mode::ttl_refresh, run.log), no_refresh_options(),
                      capped_expiry(run.log)};
    evict_the_srv(f, run);

    check_reconfirm_after_release(run, record_sends(f, seconds{116}), seconds{101});
    CHECK(f.mon.services().empty());
}

TEST_CASE("a packet after the hold's deadline but before the next sweep does not stop the reconfirm",
          "[monitor][eviction][reconfirm]")
{
    evicted_run run;
    monitor_fixture f{reconfirm_options(mdnspp::monitor_mode::ttl_refresh, run.log), no_refresh_options(),
                      capped_expiry(run.log)};
    evict_the_srv(f, run);

    f.run_scheduler_for(seconds{99});
    test_clock::advance(seconds{2});
    f.inject_from(second_sender(), response_packet({txt_record(instance_of("Alpha"), {}, 4500)}));

    check_reconfirm_after_release(run, record_sends(f, seconds{16}), seconds{103});
}

TEST_CASE("observe mode does not reconfirm when an SRV hold ends", "[monitor][eviction][reconfirm]")
{
    evicted_run run;
    monitor_fixture f{reconfirm_options(mdnspp::monitor_mode::observe, run.log), no_refresh_options(),
                      capped_expiry(run.log)};
    evict_the_srv(f, run);

    CHECK(record_sends(f, seconds{116}).empty());
    CHECK(run.log.losses.empty());
    CHECK(run.log.updates == std::vector<std::string>{"removed srv"});
}

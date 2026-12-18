#include "reconfirm_helpers.h"

#include <catch2/catch_test_macros.hpp>

using namespace mdnspp::test_support;

namespace {

mdnspp::monitor_options ttl_refresh_log(reconfirm_log &log)
{
    return reconfirm_options(mdnspp::monitor_mode::ttl_refresh, log);
}

void check_quiet_after(monitor_fixture &f, const reconfirm_log &log)
{
    CHECK(record_sends(f, seconds{12}).empty());
    CHECK(log.losses.empty());
}

}

TEST_CASE("a PTR answer during a reconfirm ends it without a loss", "[monitor][reconfirm]")
{
    reconfirm_log log;
    monitor_fixture f{ttl_refresh_log(log), no_refresh_options()};
    start_expiring(f);
    CHECK(record_sends(f, seconds{5}).size() == 2);

    f.inject(ptr_answer("Alpha", 4500));

    check_quiet_after(f, log);
    CHECK(log.updates == std::vector<std::string>{"removed srv"});
    CHECK(f.mon.services().empty());
}

TEST_CASE("an SRV returning during a reconfirm ends it without a loss", "[monitor][reconfirm]")
{
    reconfirm_log log;
    monitor_fixture f{ttl_refresh_log(log), no_refresh_options()};
    start_expiring(f);
    record_sends(f, seconds{5});

    f.inject(response_packet({srv_record(instance_of("Alpha"), "alpha.local", 8080, 4500)}));

    check_quiet_after(f, log);
    CHECK(log.updates == std::vector<std::string>{"removed srv", "added srv"});
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("an SRV goodbye never starts a reconfirm", "[monitor][reconfirm]")
{
    reconfirm_log log;
    monitor_fixture f{ttl_refresh_log(log), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});
    f.inject(instance_packet("Alpha", 4500));
    f.run_scheduler_for(seconds{1});
    f.socket().clear_sent();

    f.inject(response_packet({srv_record(instance_of("Alpha"), "alpha.local", 8080, 0)}));

    CHECK(record_sends(f, seconds{15}).empty());
    CHECK(log.updates == std::vector<std::string>{"removed srv"});
    CHECK(log.losses.empty());
}

TEST_CASE("observe mode never transmits a reconfirm query", "[monitor][reconfirm]")
{
    reconfirm_log log;
    monitor_fixture f{reconfirm_options(mdnspp::monitor_mode::observe, log), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});
    f.run_scheduler_for(seconds{1});
    f.inject(instance_packet("Alpha", 3));

    f.run_scheduler_for(seconds{15});

    CHECK(f.socket().sent_packets().empty());
    CHECK(log.updates == std::vector<std::string>{"removed srv"});
    CHECK(log.losses.empty());
}

TEST_CASE("unwatch during a reconfirm loses the instance once and stops the queries", "[monitor][reconfirm]")
{
    reconfirm_log log;
    monitor_fixture f{ttl_refresh_log(log), no_refresh_options()};
    start_expiring(f);
    record_sends(f, seconds{5});

    f.mon.unwatch("_http._tcp.local");
    f.ex.drain_posted();
    f.socket().clear_sent();

    CHECK(record_sends(f, seconds{12}).empty());
    REQUIRE(log.reasons.size() == 1);
    CHECK(log.reasons[0] == mdnspp::loss_reason::unwatched);
}

TEST_CASE("a PTR goodbye during a reconfirm loses the instance once", "[monitor][reconfirm]")
{
    reconfirm_log log;
    monitor_fixture f{ttl_refresh_log(log), no_refresh_options()};
    start_expiring(f);
    record_sends(f, seconds{5});

    f.inject(ptr_answer("Alpha", 0));
    f.run_scheduler_for(seconds{15});

    REQUIRE(log.reasons.size() == 1);
    CHECK(log.reasons[0] == mdnspp::loss_reason::goodbye);
}

TEST_CASE("instances of one type under reconfirm share one query per tick", "[monitor][reconfirm]")
{
    reconfirm_log log;
    monitor_fixture f{ttl_refresh_log(log), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});
    f.inject(instance_packet("Beta", 4500));
    f.run_scheduler_for(seconds{1});
    f.inject(instance_packet("Alpha", 3));
    f.inject(instance_packet("Gamma", 3));
    f.socket().clear_sent();

    auto sends = record_sends(f, seconds{16});

    REQUIRE(sends.size() == 4);
    for(const auto &packet : ptr_queries(f))
    {
        CHECK(answer_count(packet) == 1);
        CHECK(lists_instance(packet, "Beta"));
    }
    REQUIRE(log.losses.size() == 2);
    CHECK(within(log.losses[0], sends[0], seconds{10}, seconds{11}));
    CHECK(within(log.losses[1], sends[0], seconds{10}, seconds{11}));
}

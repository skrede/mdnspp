#include "interest.h"

#include "monitor/evict_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>

using namespace mdnspp::test_support;

namespace {

using mdnspp::monitor_mode;
using std::chrono::seconds;

void check_bounded(monitor_fixture &f)
{
    CHECK(f.mon.published_count_for_test() == 0);
    CHECK(f.mon.hold_count_for_test() == 0);
    CHECK(f.mon.reconfirm_count_for_test() == 0);
    CHECK(f.mon.refresh_schedule_count_for_test() == 0);
    CHECK(f.mon.interest_count_for_test() == 0);
    CHECK(f.mon.follow_up_count_for_test() == 0);
}

void establish_refreshing(monitor_fixture &f)
{
    establish(f);
    REQUIRE(f.mon.published_count_for_test() == 1);
    REQUIRE(f.mon.refresh_schedule_count_for_test() == 1);
}

}

TEST_CASE("a PTR goodbye leaves no per-instance state", "[resolver_state_bound]")
{
    evict_log log;
    monitor_fixture f{observing(log, monitor_mode::ttl_refresh)};
    establish_refreshing(f);

    f.inject(response_packet({ptr_record(type, instance, 0)}));
    f.run_scheduler_for(seconds{3});

    CHECK(log.lost.names.size() == 1);
    check_bounded(f);
}

TEST_CASE("a PTR expiry leaves no per-instance state", "[resolver_state_bound]")
{
    evict_log log;
    monitor_fixture f{observing(log, monitor_mode::ttl_refresh)};
    establish_refreshing(f);

    f.tick_expired_after(seconds{101});

    CHECK(log.lost.names.size() == 1);
    check_bounded(f);
}

TEST_CASE("an unwatch leaves no per-instance state", "[resolver_state_bound]")
{
    evict_log log;
    monitor_fixture f{observing(log, monitor_mode::ttl_refresh)};
    establish_refreshing(f);

    f.mon.unwatch(type);
    f.ex.drain_posted();

    CHECK(log.lost.names.size() == 1);
    check_bounded(f);
}

TEST_CASE("the release of an eviction hold leaves no per-instance state", "[resolver_state_bound]")
{
    evict_log log;
    monitor_fixture f{observing(log, monitor_mode::ttl_refresh), {}, capped_cache(log)};
    establish_refreshing(f);
    evict_the_ptr_with(f, 4500);
    REQUIRE(f.mon.hold_count_for_test() == 1);

    f.run_scheduler_for(seconds{102});

    CHECK(log.lost.names.size() == 1);
    check_bounded(f);
}

TEST_CASE("an interest that nobody answers leaves no per-instance state", "[resolver_state_bound]")
{
    interest_support::interest_log log;
    monitor_fixture f{interest_support::logging_options(monitor_mode::discover, log),
                      interest_support::fixed_delay_options()};
    interest_support::start_and_query(f);
    REQUIRE(f.mon.interest_count_for_test() == 1);

    f.run_scheduler_for(seconds{20});

    CHECK(log.lost.names.empty());
    check_bounded(f);
}

TEST_CASE("an unconfirmed SRV loss leaves no per-instance state", "[resolver_state_bound]")
{
    interest_support::interest_log log;
    monitor_fixture f{interest_support::logging_options(monitor_mode::discover, log),
                      interest_support::fixed_delay_options()};
    interest_support::start_and_query(f);
    f.inject(interest_support::complete_answer(interest_support::instance, 2));
    REQUIRE(f.mon.published_count_for_test() == 1);

    f.run_scheduler_for(seconds{16});

    check_single_loss(log.lost, "Svc._http._tcp.local.", mdnspp::loss_reason::timeout);
    check_bounded(f);
}

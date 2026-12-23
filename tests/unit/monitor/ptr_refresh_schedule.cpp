#include "mdnspp/detail/ttl_refresh.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/monitor_ptr_refresh.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/monitor_options.h"

#include "mdnspp/testing/test_clock.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <random>
#include <string>
#include <vector>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;
using namespace std::chrono_literals;

namespace {

using refresh_table = monitor_ptr_refresh<test_clock>;

const dns_name http{"_http._tcp.local"};
const dns_name ftp{"_ftp._tcp.local"};

dns_name instance_of(const std::string &label, const dns_name &type)
{
    return dns_name{label + "." + type.str()};
}

mdns_options exact_options()
{
    mdns_options opts;
    opts.ttl_refresh_thresholds = {0.80};
    opts.refresh_jitter_pct = 0.0;
    return opts;
}

std::vector<dns_name> names_of(const std::vector<due_ptr_refresh> &due)
{
    return due.empty() ? std::vector<dns_name>{} : due.front().instances;
}

}

TEST_CASE("ptr refresh schedule: fire points are those of make_refresh_schedule, jitter included",
          "[monitor][ttl_refresh]")
{
    scoped_test_clock clock_scope;
    mdns_options opts;
    std::mt19937 rng{7};
    std::mt19937 twin{7};
    refresh_table table;

    table.rebuild(http, instance_of("a", http), 1000, opts, rng);

    auto expected = make_refresh_schedule<test_clock>(1000, opts, test_clock::now(), twin);
    CHECK(table.earliest() == expected.fire_at.front());
    CHECK(*table.earliest() > test_clock::now() + 800s);
    CHECK(*table.earliest() <= test_clock::now() + 820s);
}

TEST_CASE("ptr refresh schedule: a rebuild replaces the schedule and a drop removes it", "[monitor][ttl_refresh]")
{
    scoped_test_clock clock_scope;
    std::mt19937 rng{1};
    refresh_table table;
    auto instance = instance_of("a", http);
    table.rebuild(http, instance, 100, exact_options(), rng);

    test_clock::advance(70s);
    table.rebuild(http, instance, 100, exact_options(), rng);
    CHECK(table.size() == 1);
    CHECK(table.earliest() == test_clock::now() + 80s);

    table.drop(instance);
    CHECK(table.size() == 0);
    CHECK_FALSE(table.earliest().has_value());
}

TEST_CASE("ptr refresh schedule: a type that is due takes the fire points within the next second",
          "[monitor][ttl_refresh]")
{
    scoped_test_clock clock_scope;
    std::mt19937 rng{1};
    refresh_table table;
    table.rebuild(http, instance_of("a", http), 100, exact_options(), rng);
    test_clock::advance(500ms);
    table.rebuild(http, instance_of("b", http), 100, exact_options(), rng);
    test_clock::advance(700ms);
    table.rebuild(http, instance_of("c", http), 100, exact_options(), rng);

    test_clock::advance(78800ms);
    auto due = table.take_due(test_clock::now());

    REQUIRE(due.size() == 1);
    CHECK(due[0].type == http);
    CHECK(due[0].instances == std::vector<dns_name>{instance_of("a", http), instance_of("b", http)});
    CHECK(table.size() == 1);
}

TEST_CASE("ptr refresh schedule: a point is taken early only after half of the lifetime has passed",
          "[monitor][ttl_refresh]")
{
    scoped_test_clock clock_scope;
    std::mt19937 rng{1};
    refresh_table table;
    table.rebuild(http, instance_of("a", http), 125, exact_options(), rng);
    test_clock::advance(84500ms);
    table.rebuild(http, instance_of("c", http), 20, exact_options(), rng);
    test_clock::advance(14050ms);
    table.rebuild(http, instance_of("b", http), 3, exact_options(), rng);

    test_clock::advance(1450ms);
    std::vector<dns_name> early{instance_of("a", http), instance_of("c", http)};
    CHECK(names_of(table.take_due(test_clock::now())) == early);
    CHECK(table.earliest() == test_clock::now() + 1s);

    test_clock::advance(950ms);
    CHECK(table.take_due(test_clock::now()).empty());
    test_clock::advance(50ms);
    CHECK(names_of(table.take_due(test_clock::now())) == std::vector<dns_name>{instance_of("b", http)});
}

TEST_CASE("ptr refresh schedule: only types that are due are returned", "[monitor][ttl_refresh]")
{
    scoped_test_clock clock_scope;
    std::mt19937 rng{1};
    refresh_table table;
    table.rebuild(http, instance_of("a", http), 100, exact_options(), rng);
    table.rebuild(ftp, instance_of("a", ftp), 1000, exact_options(), rng);

    test_clock::advance(80s);
    auto due = table.take_due(test_clock::now());

    REQUIRE(due.size() == 1);
    CHECK(due[0].type == http);
    CHECK(table.size() == 1);
}

TEST_CASE("ptr refresh schedule: an unwatched type gets no schedule and loses the one it had", "[monitor][ttl_refresh]")
{
    scoped_test_clock clock_scope;
    std::mt19937 rng{1};
    monitor_schedule<test_clock> schedule;
    schedule.add_watch(http, [] { return 0ms; });
    auto opts = exact_options();

    CHECK_FALSE(schedule.rebuild_ptr_refresh(ftp, instance_of("a", ftp), 100, opts, rng));
    REQUIRE(schedule.rebuild_ptr_refresh(http, instance_of("a", http), 100, opts, rng));

    test_clock::advance(79500ms);
    schedule.note_sweep(test_clock::now());
    CHECK(schedule.next_wakeup(monitor_mode::ttl_refresh) == test_clock::now() + 500ms);
    schedule.remove_watch(http);
    schedule.note_sweep(test_clock::now());
    CHECK(schedule.next_wakeup(monitor_mode::ttl_refresh) == test_clock::now() + 1s);
    test_clock::advance(1s);
    CHECK(schedule.take_due_ptr_refreshes(monitor_mode::ttl_refresh, test_clock::now()).empty());
}

TEST_CASE("ptr refresh schedule: observe mode takes and wakes for no refresh", "[monitor][ttl_refresh]")
{
    scoped_test_clock clock_scope;
    std::mt19937 rng{1};
    monitor_schedule<test_clock> schedule;
    schedule.add_watch(http, [] { return 0ms; });
    REQUIRE(schedule.rebuild_ptr_refresh(http, instance_of("a", http), 100, exact_options(), rng));

    test_clock::advance(80s);
    CHECK(schedule.take_due_ptr_refreshes(monitor_mode::observe, test_clock::now()).empty());
    schedule.note_sweep(test_clock::now());
    CHECK(schedule.next_wakeup(monitor_mode::observe) == test_clock::now() + 1s);
    CHECK(schedule.take_due_ptr_refreshes(monitor_mode::discover, test_clock::now()).size() == 1);
}

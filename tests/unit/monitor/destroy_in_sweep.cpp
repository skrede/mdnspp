#include "destroy_helpers.h"
#include "reconfirm_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <variant>
#include <algorithm>

using namespace mdnspp::test_support;

namespace {

std::size_t lost_count(const std::vector<std::string> &log)
{
    auto is_lost = [](const std::string &line) { return line.starts_with("lost"); };
    return static_cast<std::size_t>(std::ranges::count_if(log, is_lost));
}

mdnspp::cache_options capped_cache(std::size_t &evicted)
{
    auto count = [&evicted](std::vector<mdnspp::cache_entry> gone) { evicted += gone.size(); };
    return mdnspp::cache_options{.on_evicted = count, .max_entries = 100, .max_entries_per_origin = 4};
}

mdnspp::cache_options destroying_on_expired(destroyable_monitor &owner, std::size_t &calls, bool ptr_batches_only)
{
    return mdnspp::cache_options{.on_expired = [&owner, &calls, ptr_batches_only](std::vector<mdnspp::cache_entry> gone)
    {
        ++calls;
        bool has_ptr = std::ranges::any_of(gone, [](const mdnspp::cache_entry &entry)
                                           { return std::holds_alternative<mdnspp::record_ptr>(entry.record); });
        if(has_ptr || !ptr_batches_only)
            owner.mon.reset();
    }};
}

void expire_one_instance(destroyable_monitor &h)
{
    h.watch("_http._tcp.local");
    h.start();
    h.tick_for(seconds{1});
    h.inject(response_packet({ptr_record("_http._tcp.local", instance_of("Alpha"), 3),
                              srv_record(instance_of("Alpha"), "alpha.local", 8080, 3),
                              a_record("alpha.local", "192.0.2.10", 3)}));
    h.tick_for(seconds{10});
}

void start_two_expiring_srvs(destroyable_monitor &h)
{
    h.watch("_http._tcp.local");
    h.start();
    h.tick_for(seconds{1});
    h.inject(two_instances(4500, 3));
}

}

TEST_CASE("a lost callback fired by the expiry sweep destroys the monitor and ends the tick", "[monitor][destroy]")
{
    std::vector<std::string> log;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::lost, mdnspp::monitor_mode::discover), long_interval_options());
    h.watch("_http._tcp.local");
    h.start();
    h.tick_for(seconds{1});
    h.inject(two_instances(3, 3));

    h.tick_for(seconds{10});

    CHECK(lost_count(log) == 1);
    CHECK(!h.mon);
}

TEST_CASE("a callback fired by a hold release destroys the monitor before the later stages run",
          "[monitor][destroy]")
{
    std::vector<std::string> log;
    std::size_t evicted = 0;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::lost, mdnspp::monitor_mode::observe), no_refresh_options(),
             capped_cache(evicted));
    h.watch("_http._tcp.local");
    h.start();
    h.inject(response_packet({ptr_record("_http._tcp.local", instance_of("Held"), 100),
                              srv_record(instance_of("Held"), "held.local", 8080, 4500),
                              txt_record(instance_of("Held"), {}, 4500), a_record("held.local", "192.0.2.10", 4500)}));
    h.inject(response_packet({a_record("held.local", "192.0.2.11", 4500, false)}));
    REQUIRE(evicted == 1);

    h.tick_after(seconds{101});

    CHECK(lost_count(log) == 1);
    CHECK(!h.mon);
}

TEST_CASE("a lost callback fired by a failed reconfirm destroys the monitor before the next failure is handled",
          "[monitor][destroy]")
{
    std::vector<std::string> log;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::lost, mdnspp::monitor_mode::ttl_refresh), long_interval_options());
    start_two_expiring_srvs(h);

    h.tick_for(seconds{30});

    CHECK(lost_count(log) == 1);
    CHECK(!h.mon);
}

TEST_CASE("a user on_expired is not called once the monitor's own handling destroyed the monitor",
          "[monitor][destroy]")
{
    std::vector<std::string> log;
    std::size_t user_calls = 0;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::lost, mdnspp::monitor_mode::discover), long_interval_options(),
             mdnspp::cache_options{.on_expired = [&user_calls](std::vector<mdnspp::cache_entry>) { ++user_calls; }});

    expire_one_instance(h);

    CHECK(lost_count(log) == 1);
    CHECK(user_calls == 0);
}

TEST_CASE("a user on_expired that destroys the monitor ends the tick", "[monitor][destroy]")
{
    std::vector<std::string> log;
    std::size_t user_calls = 0;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::never, mdnspp::monitor_mode::discover), long_interval_options(),
             destroying_on_expired(h, user_calls, false));

    expire_one_instance(h);

    CHECK(lost_count(log) == 1);
    CHECK(user_calls == 1);
    CHECK(!h.mon);
}

TEST_CASE("a user on_expired fired by a reconfirm removal destroys the monitor before the next removal",
          "[monitor][destroy]")
{
    std::vector<std::string> log;
    std::size_t user_calls = 0;
    destroyable_monitor h;
    h.create(destroying_options(h, log, destroy_on::never, mdnspp::monitor_mode::ttl_refresh), long_interval_options(),
             destroying_on_expired(h, user_calls, true));
    start_two_expiring_srvs(h);

    h.tick_for(seconds{30});

    CHECK(lost_count(log) == 1);
    CHECK(!h.mon);
}

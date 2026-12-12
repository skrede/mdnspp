#include "evict_helpers.h"

#include "mdnspp/detail/monitor_cache_hooks.h"

#include <memory>
#include <system_error>

using namespace mdnspp::test_support;

namespace {

struct recording_reconciler
{
    std::vector<std::string> &calls;

    void expire(const std::vector<mdnspp::cache_entry> &) { calls.push_back("expire"); }
    void evicted(const std::vector<mdnspp::cache_entry> &) { calls.push_back("monitor"); }
};

}

TEST_CASE("unwatch drops the holds of the type", "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish(f);
    evict_the_ptr_with(f, 4500);

    f.mon.unwatch(type);
    f.ex.drain_posted();
    f.mon.watch(type);
    f.ex.drain_posted();
    f.inject_from(second_sender(), response_packet({ptr_record(type, instance, 4500),
                                                    srv_record(instance, host, 8080, 4500),
                                                    a_record(host, "192.0.2.10", 4500)}));

    check_single_loss(log.lost, std::string(instance) + ".", mdnspp::loss_reason::unwatched);
    CHECK(log.found == 2);
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("unwatch during a hold forgets the refresh schedule of the held instance", "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log, mdnspp::monitor_mode::ttl_refresh), {}, capped_cache(log)};
    establish(f);
    evict_the_ptr_with(f, 4500);
    REQUIRE(f.mon.refresh_schedule_count_for_test() == 1);

    f.mon.unwatch(type);
    f.ex.drain_posted();

    CHECK(f.mon.refresh_schedule_count_for_test() == 0);
}

TEST_CASE("a hold that ends with the PTR gone forgets the refresh schedule", "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log, mdnspp::monitor_mode::ttl_refresh), {}, capped_cache(log)};
    establish(f);
    evict_the_ptr_with(f, 4500);
    REQUIRE(f.mon.refresh_schedule_count_for_test() == 1);

    f.run_scheduler_for(seconds{102});

    CHECK(log.lost.names.size() == 1);
    CHECK(f.mon.refresh_schedule_count_for_test() == 0);
}

TEST_CASE("the user's on_evicted runs after the monitor handled the entries", "[monitor][eviction]")
{
    std::vector<std::string> calls;
    recording_reconciler reconciler{calls};
    auto alive = std::make_shared<bool>(true);
    auto wrapped = mdnspp::detail::wrap_cache_options(
        mdnspp::cache_options{
            .on_evicted = [&calls](std::vector<mdnspp::cache_entry>) { calls.push_back("user"); },
        },
        reconciler, alive);

    wrapped.on_evicted({});

    CHECK(calls == std::vector<std::string>{"monitor", "user"});
}

TEST_CASE("a monitor rejects a per-origin cap above the total", "[monitor][eviction][validate]")
{
    mock_executor ex;

    CHECK_THROWS_AS(test_monitor(ex, {}, {}, {}, above_total()), std::system_error);

    std::error_code ec;
    test_monitor mon{ex, mdnspp::monitor_options{}, mdnspp::socket_options{}, mdnspp::mdns_options{}, above_total(), ec};
    CHECK(ec == std::errc::invalid_argument);
}

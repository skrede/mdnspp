#include "evict_helpers.h"

using namespace mdnspp::test_support;

TEST_CASE("a capacity eviction of a published PTR reports nothing before the PTR's own deadline",
          "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish(f);

    evict_the_ptr_with(f, 4500);
    f.inject(response_packet({srv_record(instance, host, 8080, 4500)}));
    f.run_scheduler_for(seconds{99});

    CHECK(log.evicted == 1);
    CHECK(log.expired == 0);
    CHECK(log.lost.names.empty());
    CHECK(log.updates == 0);
    CHECK(f.mon.services().size() == 1);

    f.run_scheduler_for(seconds{3});
    check_single_loss(log.lost, std::string(instance) + ".", mdnspp::loss_reason::timeout);
}

TEST_CASE("a PTR re-announced during the hold keeps the instance", "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish(f);

    evict_the_ptr_with(f, 10);
    f.run_scheduler_for(seconds{50});
    f.inject(response_packet({ptr_record(type, instance, 4500)}));
    f.run_scheduler_for(seconds{60});

    CHECK(log.lost.names.empty());
    CHECK(log.updates == 0);
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("a capacity eviction of a published address reports nothing before the address's own deadline",
          "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    f.watch_and_start({type});
    f.inject(response_packet({ptr_record(type, instance, 4500), srv_record(instance, host, 8080, 4500),
                              txt_record(instance, {}, 4500), a_record(host, "192.0.2.10", 100)}));

    evict_the_ptr_with(f, 4500);
    f.run_scheduler_for(seconds{99});

    CHECK(log.updates == 0);
    CHECK(f.mon.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});

    f.run_scheduler_for(seconds{3});
    CHECK(log.updates == 2);
    CHECK(f.mon.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.11"});
    CHECK(log.lost.names.empty());
}

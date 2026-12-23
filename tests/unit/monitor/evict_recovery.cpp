#include "evict_helpers.h"

using namespace mdnspp::test_support;

namespace {

constexpr const char *subtype = "_printer._sub._http._tcp.local";

void establish_with(monitor_fixture &f, uint32_t srv_ttl, uint32_t address_ttl)
{
    f.watch_and_start({type});
    f.inject(response_packet({ptr_record(type, instance, 4500), srv_record(instance, host, 8080, srv_ttl),
                              txt_record(instance, {}, 4500), a_record(host, "192.0.2.10", address_ttl)}));
    REQUIRE(f.mon.services().size() == 1);
}

void announce_evicted_ptr_again(monitor_fixture &f, uint32_t ttl)
{
    evict_the_ptr_with(f, 4500);
    f.run_scheduler_for(seconds{10});
    f.inject_from(second_sender(), response_packet({ptr_record(type, instance, ttl)}));
}

}

TEST_CASE("an evicted PTR that is announced again ends the hold, so a later SRV move is reported at once",
          "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish(f);
    announce_evicted_ptr_again(f, 4500);
    std::size_t before = log.updates;

    f.inject_from(second_sender(), response_packet({srv_record(instance, host, 9999, 4500)}));

    CHECK(log.updates == before + 2);
    CHECK(f.mon.services()[0].port == 9999);
    CHECK(log.lost.names.empty());
}

TEST_CASE("an evicted PTR that is announced again ends the hold, so a later PTR goodbye is a goodbye loss",
          "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish(f);
    announce_evicted_ptr_again(f, 4500);

    f.inject_from(second_sender(), response_packet({ptr_record(type, instance, 0)}));
    f.run_scheduler_for(seconds{3});

    check_single_loss(log.lost, std::string(instance) + ".", mdnspp::loss_reason::goodbye);
    CHECK(f.mon.services().empty());
}

TEST_CASE("a PTR goodbye while an evicted SRV holds the instance is reported at once as a goodbye loss",
          "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish_with(f, 100, 4500);
    evict_the_ptr_with(f, 4500);
    REQUIRE(log.evicted == 1);

    f.inject(response_packet({ptr_record(type, instance, 0)}));
    f.run_scheduler_for(seconds{3});

    check_single_loss(log.lost, std::string(instance) + ".", mdnspp::loss_reason::goodbye);
}

TEST_CASE("a goodbye for an evicted PTR ends the held instance at once as a goodbye", "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish(f);
    evict_the_ptr_with(f, 4500);
    REQUIRE(log.evicted == 1);

    f.inject(response_packet({ptr_record(type, instance, 0)}));
    f.run_scheduler_for(seconds{2});

    check_single_loss(log.lost, std::string(instance) + ".", mdnspp::loss_reason::goodbye);
    CHECK(f.mon.services().empty());
}

TEST_CASE("an evicted address that is announced again ends the hold", "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish_with(f, 4500, 100);
    evict_the_ptr_with(f, 4500);
    REQUIRE(log.updates == 0);

    f.inject_from(second_sender(), response_packet({a_record(host, "192.0.2.10", 4500, false)}));

    CHECK(log.updates == 1);
    CHECK(f.mon.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10", "192.0.2.11"});
}

TEST_CASE("a goodbye of a subtype PTR naming a held instance leaves the hold in place", "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish(f);
    evict_the_ptr_with(f, 4500);
    REQUIRE(f.mon.hold_count_for_test() == 1);

    f.inject_from(second_sender(), response_packet({ptr_record(subtype, instance, 0)}));
    f.run_scheduler_for(seconds{3});

    CHECK(log.lost.names.empty());
    CHECK(f.mon.hold_count_for_test() == 1);
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("an expired PTR of another owner naming a held instance leaves the hold in place", "[monitor][eviction]")
{
    evict_log log;
    monitor_fixture f{observing(log), no_refresh_options(), capped_cache(log)};
    establish(f);
    evict_the_ptr_with(f, 4500);
    REQUIRE(f.mon.hold_count_for_test() == 1);

    f.inject_from(second_sender(), response_packet({ptr_record(subtype, instance, 2)}));
    f.run_scheduler_for(seconds{4});

    CHECK(log.lost.names.empty());
    CHECK(f.mon.hold_count_for_test() == 1);
    CHECK(f.mon.services().size() == 1);
}

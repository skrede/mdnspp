#include "cost_rig.h"

#include <catch2/catch_test_macros.hpp>

#include <cstddef>

using namespace mdnspp::test_support;

namespace {

constexpr std::size_t bound = 4;

void check_independent_of_cache(const packet_records &packet)
{
    std::size_t small_reads = 0;
    std::size_t large_reads = 0;
    {
        cost_rig rig{100};
        small_reads = rig.reads_of(packet);
        CHECK(rig.events == 0);
        CHECK(rig.f.mon.services().size() == 1);
    }
    {
        cost_rig rig{1000};
        large_reads = rig.reads_of(packet);
        CHECK(rig.events == 0);
        CHECK(rig.f.mon.services().size() == 1);
    }
    CHECK(small_reads == large_reads);
    CHECK(large_reads <= bound);
}

}

TEST_CASE("an unrelated TXT record reads as few cached records with 1000 instances cached as with 100",
          "[resolver_monitor_cost]")
{
    check_independent_of_cache({txt_record("Other._ipp._tcp.local", {{"k", "v"}}, 4500)});
}

TEST_CASE("an address record of an unrelated host reads as few cached records with 1000 instances cached as with 100",
          "[resolver_monitor_cost]")
{
    check_independent_of_cache({a_record("unrelated.local", "198.51.100.7", 4500)});
}

TEST_CASE("an SRV record of an unrelated name reads as few cached records with 1000 instances cached as with 100",
          "[resolver_monitor_cost]")
{
    check_independent_of_cache({srv_record("Other._ipp._tcp.local", "printer.local", 631, 4500)});
}

TEST_CASE("an unrelated record's expiry reads as few cached records with 1000 instances cached as with 100",
          "[resolver_monitor_cost]")
{
    cost_rig small_rig{100};
    cost_rig large_rig{1000};
    auto record = txt_record("Other._ipp._tcp.local", {{"k", "v"}}, 10);

    std::size_t small_reads = small_rig.reads_of_expiry_of(record);
    std::size_t large_reads = large_rig.reads_of_expiry_of(record);

    CHECK(small_reads == large_reads);
    CHECK(large_reads <= bound);
    CHECK(large_rig.events == 0);
}

TEST_CASE("an address record still completes the instances whose SRV targets its host", "[resolver_monitor_cost]")
{
    cost_rig rig{3};
    rig.f.inject(response_packet({ptr_record(http, "Beta._http._tcp.local", 4500),
                                  srv_record("Beta._http._tcp.local", "beta.local", 9090, 4500)}));
    REQUIRE(rig.f.mon.services().size() == 1);

    rig.f.inject(response_packet({a_record("beta.local", "192.0.2.20", 4500)}));

    CHECK(rig.f.mon.services().size() == 2);
}

#include "monitor/fixture.h"

#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>

namespace {

using namespace mdnspp::test_support;
using records = std::vector<mdnspp::mdns_record_variant>;

constexpr const char *http = "_http._tcp.local";
constexpr const char *alpha = "Alpha._http._tcp.local";
constexpr std::size_t bound = 4;

struct cost_rig
{
    explicit cost_rig(std::size_t instances)
        : events(0)
        , f{counting(events), no_refresh_options(), roomy_cache()}
    {
        f.watch_and_start({http});
        for(std::size_t first = 0; first < instances; first += 25)
            f.inject(response_packet(pointers(first, std::min<std::size_t>(25, instances - first))));
        f.inject(response_packet({ptr_record(http, alpha, 4500), srv_record(alpha, "alpha.local", 8080, 4500),
                                  a_record("alpha.local", "192.0.2.10", 4500)}));
        events = 0;
    }

    std::size_t reads_of(const records &packet)
    {
        std::size_t before = f.mon.cache_reads_for_test();
        f.inject(response_packet(packet));
        return f.mon.cache_reads_for_test() - before;
    }

    std::size_t reads_of_expiry_of(const mdnspp::mdns_record_variant &record)
    {
        f.inject(response_packet({record}));
        std::size_t before = f.mon.cache_reads_for_test();
        f.tick_expired_after(std::chrono::seconds{11});
        return f.mon.cache_reads_for_test() - before;
    }

    std::size_t events;
    monitor_fixture f;

private:
    static mdnspp::monitor_options counting(std::size_t &events)
    {
        mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
        opts.on_found = [&events](const mdnspp::resolved_service &) { ++events; };
        opts.on_lost = [&events](const mdnspp::resolved_service &, mdnspp::loss_reason) { ++events; };
        opts.on_updated = [&events](const mdnspp::resolved_service &, mdnspp::update_event, mdnspp::dns_type)
        {
            ++events;
        };
        return opts;
    }

    static mdnspp::cache_options roomy_cache()
    {
        return mdnspp::cache_options{.max_entries = 100000, .max_entries_per_origin = 100000};
    }

    static records pointers(std::size_t first, std::size_t count)
    {
        records batch;
        for(std::size_t i = first; i < first + count; ++i)
            batch.push_back(ptr_record(http, "Inst-" + std::to_string(i) + "._http._tcp.local", 4500));
        return batch;
    }
};

void check_independent_of_cache(const records &packet)
{
    std::size_t small = 0;
    std::size_t large = 0;
    {
        cost_rig rig{100};
        small = rig.reads_of(packet);
        CHECK(rig.events == 0);
        CHECK(rig.f.mon.services().size() == 1);
    }
    {
        cost_rig rig{1000};
        large = rig.reads_of(packet);
        CHECK(rig.events == 0);
        CHECK(rig.f.mon.services().size() == 1);
    }
    CHECK(small == large);
    CHECK(large <= bound);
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
    cost_rig small{100};
    cost_rig large{1000};
    auto record = txt_record("Other._ipp._tcp.local", {{"k", "v"}}, 10);

    std::size_t small_reads = small.reads_of_expiry_of(record);
    std::size_t large_reads = large.reads_of_expiry_of(record);

    CHECK(small_reads == large_reads);
    CHECK(large_reads <= bound);
    CHECK(large.events == 0);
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

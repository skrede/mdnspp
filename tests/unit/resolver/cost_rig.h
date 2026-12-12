#ifndef HPP_GUARD_MDNSPP_RESOLVER_COST_RIG_H
#define HPP_GUARD_MDNSPP_RESOLVER_COST_RIG_H

#include "monitor/fixture.h"

#include "support/response_packets.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <algorithm>

namespace {

using packet_records = std::vector<mdnspp::mdns_record_variant>;

constexpr const char *http = "_http._tcp.local";
constexpr const char *alpha = "Alpha._http._tcp.local";
struct cost_rig
{
    explicit cost_rig(std::size_t instances)
        : events(0)
        , f{counting(events), no_refresh_options(), roomy_cache()}
    {
        f.watch_and_start({http});
        for(std::size_t first = 0; first < instances; first += 25)
            f.inject(
                mdnspp::test_support::response_packet(pointers(first, std::min<std::size_t>(25, instances - first))));
        f.inject(
            mdnspp::test_support::response_packet({mdnspp::test_support::ptr_record(http, alpha, 4500),
                                                   mdnspp::test_support::srv_record(alpha, "alpha.local", 8080, 4500),
                                                   mdnspp::test_support::a_record("alpha.local", "192.0.2.10", 4500)}));
        events = 0;
    }

    std::size_t reads_of(const packet_records &packet)
    {
        std::size_t before = f.mon.cache_reads_for_test();
        f.inject(mdnspp::test_support::response_packet(packet));
        return f.mon.cache_reads_for_test() - before;
    }

    std::size_t reads_of_expiry_of(const mdnspp::mdns_record_variant &record)
    {
        f.inject(mdnspp::test_support::response_packet({record}));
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

    static packet_records pointers(std::size_t first, std::size_t count)
    {
        packet_records batch;
        for(std::size_t i = first; i < first + count; ++i)
            batch.push_back(
                mdnspp::test_support::ptr_record(http, "Inst-" + std::to_string(i) + "._http._tcp.local", 4500));
        return batch;
    }
};

}

#endif

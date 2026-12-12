#ifndef HPP_GUARD_MDNSPP_MONITOR_EVICT_HELPERS_H
#define HPP_GUARD_MDNSPP_MONITOR_EVICT_HELPERS_H

#include "fixture.h"

#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>

namespace {

using std::chrono::seconds;

constexpr const char *type = "_http._tcp.local";
constexpr const char *instance = "Held._http._tcp.local";
constexpr const char *host = "held.local";

struct evict_log
{
    loss_log lost;
    std::size_t found;
    std::size_t updates;
    std::size_t evicted;
    std::size_t expired;

    evict_log()
        : lost()
        , found(0)
        , updates(0)
        , evicted(0)
        , expired(0)
    {
    }
};

inline mdnspp::monitor_options observing(evict_log &log, mdnspp::monitor_mode mode = mdnspp::monitor_mode::observe)
{
    mdnspp::monitor_options opts = loss_options(log.lost);
    opts.mode = mode;
    opts.on_found = [&log](const mdnspp::resolved_service &) { ++log.found; };
    opts.on_updated = [&log](const mdnspp::resolved_service &, mdnspp::update_event, mdnspp::dns_type) { ++log.updates; };
    return opts;
}

inline mdnspp::cache_options capped_cache(evict_log &log)
{
    return mdnspp::cache_options{
        .on_expired = [&log](std::vector<mdnspp::cache_entry> gone) { log.expired += gone.size(); },
        .on_evicted = [&log](std::vector<mdnspp::cache_entry> gone) { log.evicted += gone.size(); },
        .max_entries = 100,
        .max_entries_per_origin = 4,
    };
}

inline mdnspp::cache_options above_total()
{
    return mdnspp::cache_options{.max_entries = 10, .max_entries_per_origin = 11};
}

inline void establish(monitor_fixture &f)
{
    f.watch_and_start({type});
    f.inject(mdnspp::test_support::response_packet({mdnspp::test_support::ptr_record(type, instance, 100),
                                                    mdnspp::test_support::srv_record(instance, host, 8080, 4500),
                                                    mdnspp::test_support::txt_record(instance, {}, 4500),
                                                    mdnspp::test_support::a_record(host, "192.0.2.10", 4500)}));
    REQUIRE(f.mon.services().size() == 1);
}

inline void evict_the_ptr_with(monitor_fixture &f, uint32_t second_a_ttl)
{
    f.inject(mdnspp::test_support::response_packet(
        {mdnspp::test_support::a_record(host, "192.0.2.11", second_a_ttl, false)}));
}

}

#endif

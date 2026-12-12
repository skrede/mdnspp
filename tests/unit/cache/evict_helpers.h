#ifndef HPP_GUARD_MDNSPP_CACHE_EVICT_HELPERS_H
#define HPP_GUARD_MDNSPP_CACHE_EVICT_HELPERS_H

#include "helpers.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>

namespace {

struct eviction_log
{
    std::vector<cache_entry> evicted;
    std::vector<cache_entry> expired;
    std::size_t evict_calls;

    eviction_log()
        : evicted()
        , expired()
        , evict_calls(0)
    {
    }
};

inline cache_options capped(eviction_log &log, std::size_t total, std::size_t per_origin)
{
    return cache_options{
        .on_expired = [&log](std::vector<cache_entry> entries) { log.expired = std::move(entries); },
        .on_evicted = [&log](std::vector<cache_entry> entries)
        {
            ++log.evict_calls;
            log.evicted = std::move(entries);
        },
        .max_entries = total,
        .max_entries_per_origin = per_origin,
    };
}

inline std::string address_of(const cache_entry &entry)
{
    return std::get<record_a>(entry.record).address_string;
}

inline std::size_t held_by(const record_cache<clock_type> &cache, const endpoint &origin)
{
    std::size_t count = 0;
    for(const auto &entry : cache.snapshot())
    {
        if(entry.origin.address == origin.address)
            ++count;
    }
    return count;
}

inline void insert_a(record_cache<clock_type> &cache, const std::string &address, uint32_t ttl, const endpoint &origin)
{
    cache.insert(make_a_record("myhost.local.", address, ttl), origin);
}

}

#endif

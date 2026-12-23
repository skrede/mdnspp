#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_ADOPTION_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_ADOPTION_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/record_cache_access.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/record_cache.h"

#include <random>
#include <vector>
#include <cstdint>
#include <variant>
#include <optional>

namespace mdnspp::detail {

// Without the TTL of a record that just arrived, the schedule is built from the cached record, unless there is one.
template <typename Clock>
bool refresh_srv(monitor_schedule<Clock> &schedule, const dns_name &instance, std::optional<uint32_t> wire_ttl,
                 const record_cache<Clock> &cache, const mdns_options &opts, std::mt19937 &rng)
{
    auto &table = schedule.srv_refresh();
    if(wire_ttl)
    {
        table.rebuild(instance, *wire_ttl, opts, rng);
        return true;
    }
    return !table.scheduled(instance)
        && table.adopt(instance, record_cache_access<Clock>::lookup(cache, instance, dns_type::srv), opts, rng);
}

template <typename Clock>
bool refresh_ptr(monitor_schedule<Clock> &schedule, const dns_name &type, const dns_name &instance,
                 std::optional<uint32_t> wire_ttl, const record_cache<Clock> &cache, const mdns_options &opts,
                 std::mt19937 &rng)
{
    if(wire_ttl)
        return schedule.rebuild_ptr_refresh(type, instance, *wire_ttl, opts, rng);
    auto &table = schedule.ptr_refresh();
    if(!schedule.watching(type) || table.scheduled(type, instance))
        return false;
    auto ptrs = record_cache_access<Clock>::lookup(cache, type, dns_type::ptr);
    std::erase_if(ptrs, [&](const cached_record &cached)
    {
        const auto *ptr = std::get_if<record_ptr>(&cached.entry.record);
        return !ptr || ptr->ptr_name != instance;
    });
    table.drop(instance);
    table.adopt(type, ptrs, opts, rng);
    return true;
}

// The records of a type cached before its watch started (RFC 6762 section 5.2).
template <typename Clock>
void adopt_cached(monitor_schedule<Clock> &schedule, const dns_name &type, const record_cache<Clock> &cache,
                  const mdns_options &opts, std::mt19937 &rng)
{
    auto ptrs = record_cache_access<Clock>::lookup(cache, type, dns_type::ptr);
    schedule.ptr_refresh().adopt(type, ptrs, opts, rng);
    for(const auto &cached : ptrs)
    {
        if(const auto *ptr = std::get_if<record_ptr>(&cached.entry.record); ptr && !cached.entry.goodbye)
            refresh_srv(schedule, ptr->ptr_name, std::nullopt, cache, opts, rng);
    }
}

}

#endif

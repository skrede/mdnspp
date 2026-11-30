#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_EVICT_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_EVICT_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/record_cache_slot.h"

#include "mdnspp/records.h"

#include <string>
#include <cstddef>
#include <optional>
#include <unordered_map>

namespace mdnspp::detail {

struct cache_caps
{
    std::size_t total;
    std::size_t per_origin;
};

using pinned_predicate = move_only_function<bool(const mdns_record_variant &)>;

using origin_counts = std::unordered_map<std::string, std::size_t>;

inline bool at_origin_cap(const origin_counts &counts, const std::string &origin, const cache_caps &caps)
{
    auto it = counts.find(origin);
    return it != counts.end() && it->second >= caps.per_origin;
}

inline bool outranks(const origin_counts::value_type &a, const origin_counts::value_type &b,
                     const std::string &inserting)
{
    if(a.second != b.second)
        return a.second > b.second;
    return a.first == inserting || (b.first != inserting && a.first < b.first);
}

inline std::string largest_origin(const origin_counts &counts, const std::string &inserting)
{
    auto best = counts.end();
    for(auto it = counts.begin(); it != counts.end(); ++it)
    {
        if(best == counts.end() || outranks(*it, *best, inserting))
            best = it;
    }
    return best == counts.end() ? inserting : best->first;
}

inline std::optional<std::string> offending_origin(const origin_counts &counts, const std::string &inserting,
                                                   const cache_caps &caps, std::size_t size)
{
    if(at_origin_cap(counts, inserting, caps))
        return inserting;
    if(size >= caps.total)
        return largest_origin(counts, inserting);
    return std::nullopt;
}

template <typename TimePoint>
bool evicts_before(const record_cache_slot<TimePoint> &a, const record_cache_slot<TimePoint> &b)
{
    auto deadline_a = effective_deadline(a);
    auto deadline_b = effective_deadline(b);
    return deadline_a != deadline_b ? deadline_a < deadline_b : a.generation < b.generation;
}

template <typename Slot>
bool better_victim(const Slot &candidate, bool candidate_pinned, const Slot &current, bool current_pinned)
{
    if(candidate_pinned != current_pinned)
        return current_pinned;
    return evicts_before(candidate, current);
}

template <typename Map>
typename Map::iterator soonest_expiring(Map &entries, const std::string &origin, pinned_predicate &pinned)
{
    auto victim = entries.end();
    bool victim_pinned = false;
    for(auto it = entries.begin(); it != entries.end(); ++it)
    {
        if(it->second.origin.address != origin)
            continue;
        bool is_pinned = pinned && pinned(it->second.record);
        if(victim == entries.end() || better_victim(it->second, is_pinned, victim->second, victim_pinned))
        {
            victim = it;
            victim_pinned = is_pinned;
        }
    }
    return victim;
}

}

#endif

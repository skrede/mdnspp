#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_FLUSH_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_FLUSH_H

#include "mdnspp/detail/record_cache_slot.h"

#include "mdnspp/cache_entry.h"

#include <chrono>
#include <vector>
#include <cstdint>
#include <utility>

namespace mdnspp::detail {

struct cache_flush_marks
{
    cache_entry authoritative;
    std::vector<cache_entry> affected;
};

// RFC 6762 section 10.2: all old records with that name, rrtype and rrclass that were received more than one second
// ago are declared invalid, and marked to expire from the cache in one second. The record that carried the bit is
// found by its generation, and the rule has no origin qualifier.
template <typename Iterator, typename TimePoint>
cache_flush_marks mark_cache_flush(std::pair<Iterator, Iterator> range, uint64_t authoritative_generation,
                                   TimePoint now)
{
    constexpr std::chrono::seconds window{1};
    auto deadline = now + window;
    cache_flush_marks marks;
    auto [it, end] = range;
    for (; it != end; ++it)
    {
        auto &slot = it->second;
        if (slot.generation == authoritative_generation)
            marks.authoritative = to_cache_entry(slot, now);
        else if (now - slot.inserted_at > window && deadline < effective_deadline(slot))
        {
            slot.flush_deadline = deadline;
            marks.affected.push_back(to_cache_entry(slot, now));
        }
    }
    return marks;
}

}

#endif

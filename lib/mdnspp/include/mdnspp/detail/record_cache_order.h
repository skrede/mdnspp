#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_ORDER_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_ORDER_H

#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_evict.h"

#include <set>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <iterator>
#include <optional>
#include <unordered_map>

namespace mdnspp::detail {

// A slot must be reported to note_removed while it still holds the state it was added with, so every change of its
// deadline, generation or origin is bracketed by note_removed and note_added.
template <typename Iterator>
class record_cache_order
{
    using slot_type = typename std::iterator_traits<Iterator>::value_type::second_type;
    using time_point = decltype(effective_deadline(std::declval<const slot_type &>()));
    using rank = std::pair<std::size_t, std::string>;

    struct entry
    {
        time_point deadline;
        uint64_t generation;
        Iterator slot;
    };

    struct entry_before
    {
        bool operator()(const entry &a, const entry &b) const
        {
            return a.deadline != b.deadline ? a.deadline < b.deadline : a.generation < b.generation;
        }
    };

    struct rank_before
    {
        bool operator()(const rank &a, const rank &b) const
        {
            return a.first != b.first ? a.first > b.first : a.second < b.second;
        }
    };

    using origin_set = std::set<entry, entry_before>;

public:
    record_cache_order()
        : m_records()
        , m_ranking()
        , m_visits(0)
    {
    }

    void note_added(Iterator slot)
    {
        const auto &origin = slot->second.origin.address;
        auto &records = m_records[origin];
        rerank(origin, records.size(), records.size() + 1);
        records.insert(entry_of(slot));
    }

    void note_removed(Iterator slot)
    {
        const auto &origin = slot->second.origin.address;
        auto found = m_records.find(origin);
        found->second.erase(entry_of(slot));
        rerank(origin, found->second.size() + 1, found->second.size());
        if(found->second.empty())
            m_records.erase(found);
    }

    std::size_t count(const std::string &origin) const
    {
        auto found = m_records.find(origin);
        return found == m_records.end() ? 0 : found->second.size();
    }

    bool at_cap(const std::string &origin, const cache_caps &caps) const
    {
        auto held = count(origin);
        return held > 0 && held >= caps.per_origin;
    }

    std::optional<std::string> offender(const std::string &inserting, const cache_caps &caps, std::size_t size)
    {
        if(at_cap(inserting, caps))
            return inserting;
        if(size < caps.total)
            return std::nullopt;
        ++m_visits;
        if(m_ranking.empty() || count(inserting) == m_ranking.begin()->first)
            return inserting;
        return m_ranking.begin()->second;
    }

    Iterator victim(const std::string &origin, pinned_predicate &pinned, Iterator none)
    {
        auto found = m_records.find(origin);
        if(found == m_records.end())
            return none;
        for(const auto &candidate : found->second)
        {
            ++m_visits;
            if(!(pinned && pinned(candidate.slot->second.record)))
                return candidate.slot;
        }
        return found->second.begin()->slot;
    }

    std::vector<Iterator> in_order(const std::string &origin) const
    {
        std::vector<Iterator> slots;
        auto found = m_records.find(origin);
        if(found != m_records.end())
        {
            for(const auto &candidate : found->second)
                slots.push_back(candidate.slot);
        }
        return slots;
    }

    std::size_t visits() const
    {
        return m_visits;
    }

private:
    std::unordered_map<std::string, origin_set> m_records;
    std::set<rank, rank_before> m_ranking;
    std::size_t m_visits;

    static entry entry_of(Iterator slot)
    {
        return entry{effective_deadline(slot->second), slot->second.generation, slot};
    }

    void rerank(const std::string &origin, std::size_t from, std::size_t to)
    {
        if(from > 0)
            m_ranking.erase(rank{from, origin});
        if(to > 0)
            m_ranking.insert(rank{to, origin});
    }
};

}

#endif

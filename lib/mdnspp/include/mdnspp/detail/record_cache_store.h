#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_STORE_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_STORE_H

#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_evict.h"
#include "mdnspp/detail/record_cache_flush.h"
#include "mdnspp/detail/record_cache_order.h"
#include "mdnspp/detail/record_cache_targets.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/cache_entry.h"

#include <map>
#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <iterator>

namespace mdnspp::detail {

template <typename TimePoint>
class record_cache_store
{
    using slot_type = record_cache_slot<TimePoint>;
    using map_type = std::multimap<record_name_type, slot_type>;

public:
    using iterator = typename map_type::iterator;
    using const_iterator = typename map_type::const_iterator;

    struct upsert_result
    {
        iterator slot;
        std::vector<cache_entry> evicted;
    };

    record_cache_store()
        : m_entries()
        , m_order()
        , m_generation(0)
        , m_targets()
    {
    }

    upsert_result upsert(const record_name_type &key, mdns_record_variant rec, endpoint origin, TimePoint now,
                         const cache_caps &caps, pinned_predicate &pinned)
    {
        auto [it, end] = m_entries.equal_range(key);
        for (; it != end; ++it)
        {
            if (record_identity_equal(it->second.record, rec))
                return refresh(it, std::move(rec), std::move(origin), now, caps, pinned);
        }
        return add(key, std::move(rec), std::move(origin), now, caps, pinned);
    }

    void goodbye(const record_name_type &key, const mdns_record_variant &rec, TimePoint now, std::chrono::seconds grace)
    {
        auto [it, end] = m_entries.equal_range(key);
        for (; it != end; ++it)
        {
            if (record_identity_equal(it->second.record, rec))
                reordering(it, std::next(it), [&] { shorten_to_goodbye(it->second, now, grace); });
        }
    }

    std::vector<cache_entry> remove(const record_name_type &key, const mdns_record_variant &rec, TimePoint now)
    {
        auto [it, end] = m_entries.equal_range(key);
        for (; it != end; ++it)
        {
            if (!record_identity_equal(it->second.record, rec))
                continue;
            std::vector<cache_entry> removed{to_cache_entry(it->second, now)};
            erase_slot(it);
            return removed;
        }
        return {};
    }

    std::vector<cache_entry> take_expired(TimePoint now)
    {
        std::vector<cache_entry> expired;
        for (auto it = m_entries.begin(); it != m_entries.end(); )
        {
            if (!is_expired(it->second, now))
            {
                ++it;
                continue;
            }
            expired.push_back(to_cache_entry(it->second, now));
            it = erase_slot(it);
        }
        return expired;
    }

    std::pair<const_iterator, const_iterator> range(const record_name_type &key) const
    {
        return m_entries.equal_range(key);
    }

    const map_type &entries() const
    {
        return m_entries;
    }

    const record_target_index &targets() const
    {
        return m_targets;
    }

    const record_cache_order<iterator> &order() const
    {
        return m_order;
    }

    std::size_t size() const
    {
        return m_entries.size();
    }

    cache_flush_marks mark_flush(const record_name_type &key, uint64_t generation, TimePoint now)
    {
        auto [first, last] = m_entries.equal_range(key);
        cache_flush_marks marks;
        reordering(first, last, [&] { marks = mark_cache_flush(std::pair{first, last}, generation, now); });
        return marks;
    }

private:
    map_type m_entries;
    record_cache_order<iterator> m_order;
    uint64_t m_generation;
    record_target_index m_targets;

    upsert_result add(const record_name_type &key, mdns_record_variant rec, endpoint origin, TimePoint now,
                      const cache_caps &caps, pinned_predicate &pinned)
    {
        std::vector<cache_entry> evicted;
        evict(evicted, rrset_victim(m_entries, key, origin.address, caps.per_rrset, pinned), now);
        if (auto offender = m_order.offender(origin.address, caps, m_entries.size()))
            evict(evicted, m_order.victim(*offender, pinned, m_entries.end()), now);
        auto slot = m_entries.emplace(key, make_slot(std::move(rec), std::move(origin), now, ++m_generation));
        m_order.note_added(slot);
        m_targets.note_added(slot->second.record);
        return {slot, std::move(evicted)};
    }

    upsert_result refresh(iterator it, mdns_record_variant rec, endpoint origin, TimePoint now,
                          const cache_caps &caps, pinned_predicate &pinned)
    {
        std::vector<cache_entry> evicted;
        if (origin.address != it->second.origin.address && m_order.at_cap(origin.address, caps))
            evict(evicted, m_order.victim(origin.address, pinned, m_entries.end()), now);
        reordering(it, std::next(it), [&]
        {
            replace_slot(it->second, std::move(rec), std::move(origin), now);
            it->second.generation = ++m_generation;
        });
        return {it, std::move(evicted)};
    }

    void evict(std::vector<cache_entry> &evicted, iterator victim, TimePoint now)
    {
        if (victim == m_entries.end())
            return;
        evicted.push_back(to_cache_entry(victim->second, now));
        erase_slot(victim);
    }

    iterator erase_slot(iterator it)
    {
        m_targets.note_removed(it->second.record);
        m_order.note_removed(it);
        return m_entries.erase(it);
    }

    template <typename Mutate>
    void reordering(iterator first, iterator last, Mutate &&mutate)
    {
        for (auto it = first; it != last; ++it)
            m_order.note_removed(it);
        mutate();
        for (auto it = first; it != last; ++it)
            m_order.note_added(it);
    }
};

}

#endif

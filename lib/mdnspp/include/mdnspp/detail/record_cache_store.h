#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_STORE_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_STORE_H

#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_evict.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/cache_entry.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <unordered_map>

namespace mdnspp::detail {

template <typename TimePoint>
class record_cache_store
{
    using slot_type = record_cache_slot<TimePoint>;
    using map_type = std::unordered_multimap<record_name_type, slot_type, record_name_type_hash>;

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
        , m_counts()
        , m_generation(0)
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
                shorten_to_goodbye(it->second, now, grace);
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

    std::pair<iterator, iterator> range(const record_name_type &key)
    {
        return m_entries.equal_range(key);
    }

    std::pair<const_iterator, const_iterator> range(const record_name_type &key) const
    {
        return m_entries.equal_range(key);
    }

    const map_type &entries() const
    {
        return m_entries;
    }

    std::size_t size() const
    {
        return m_entries.size();
    }

private:
    map_type m_entries;
    origin_counts m_counts;
    uint64_t m_generation;

    upsert_result add(const record_name_type &key, mdns_record_variant rec, endpoint origin, TimePoint now,
                      const cache_caps &caps, pinned_predicate &pinned)
    {
        std::vector<cache_entry> evicted;
        if (auto offender = offending_origin(m_counts, origin.address, caps, m_entries.size()))
            evicted = evict_from(*offender, now, pinned);
        ++m_counts[origin.address];
        auto slot = m_entries.emplace(key, new_slot(std::move(rec), std::move(origin), now, ++m_generation));
        return {slot, std::move(evicted)};
    }

    upsert_result refresh(iterator it, mdns_record_variant rec, endpoint origin, TimePoint now,
                          const cache_caps &caps, pinned_predicate &pinned)
    {
        std::vector<cache_entry> evicted;
        if (origin.address != it->second.origin.address)
        {
            if (at_origin_cap(m_counts, origin.address, caps))
                evicted = evict_from(origin.address, now, pinned);
            forget_origin(it->second.origin.address);
            ++m_counts[origin.address];
        }
        replace_slot(it->second, std::move(rec), std::move(origin), now);
        it->second.generation = ++m_generation;
        return {it, std::move(evicted)};
    }

    std::vector<cache_entry> evict_from(const std::string &origin, TimePoint now, pinned_predicate &pinned)
    {
        auto victim = soonest_expiring(m_entries, origin, pinned);
        if (victim == m_entries.end())
            return {};
        std::vector<cache_entry> evicted{to_cache_entry(victim->second, now)};
        erase_slot(victim);
        return evicted;
    }

    iterator erase_slot(iterator it)
    {
        forget_origin(it->second.origin.address);
        return m_entries.erase(it);
    }

    void forget_origin(const std::string &origin)
    {
        auto it = m_counts.find(origin);
        if (it != m_counts.end() && --it->second == 0)
            m_counts.erase(it);
    }

    static slot_type new_slot(mdns_record_variant rec, endpoint origin, TimePoint now, uint64_t generation)
    {
        auto flush = extract_cache_flush(rec);
        auto ttl = extract_ttl(rec);
        return slot_type{
            .record = std::move(rec),
            .origin = std::move(origin),
            .cache_flush = flush,
            .wire_ttl = ttl,
            .inserted_at = now,
            .generation = generation,
        };
    }
};

}

#endif

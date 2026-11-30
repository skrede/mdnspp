#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_STORE_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_STORE_H

#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/cache_entry.h"

#include <chrono>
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

    record_cache_store()
        : m_entries()
        , m_generation(0)
    {
    }

    iterator upsert(const record_name_type &key, mdns_record_variant rec, endpoint origin, TimePoint now)
    {
        auto [it, end] = m_entries.equal_range(key);
        for (; it != end; ++it)
        {
            if (record_identity_equal(it->second.record, rec))
            {
                replace_slot(it->second, std::move(rec), std::move(origin), now);
                it->second.generation = ++m_generation;
                return it;
            }
        }
        return m_entries.emplace(key, new_slot(std::move(rec), std::move(origin), now, ++m_generation));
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
            it = m_entries.erase(it);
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
    uint64_t m_generation;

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

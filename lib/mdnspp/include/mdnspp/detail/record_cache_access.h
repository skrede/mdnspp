#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_ACCESS_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_ACCESS_H

#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_evict.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/record_cache.h"

#include <mutex>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <shared_mutex>

namespace mdnspp::detail {

template <typename Clock>
struct record_cache_access
{
    static std::vector<cached_record> lookup(const record_cache<Clock> &cache, dns_name name, dns_type type,
                                             dns_class rclass = dns_class::in)
    {
        std::shared_lock lock(cache.m_mutex);

        auto now = Clock::now();
        std::vector<cached_record> result;

        auto [it, end] = cache.m_store.range(record_name_type{std::move(name), type, rclass});
        for (; it != end; ++it)
            result.push_back(to_cached_record(it->second, now));

        return result;
    }

    static std::vector<dns_name> owners_targeting(const record_cache<Clock> &cache, const dns_name &target,
                                                  dns_type type, dns_class rclass = dns_class::in)
    {
        std::shared_lock lock(cache.m_mutex);
        return cache.m_store.targets().owners(target, type, rclass);
    }

    static std::vector<cache_entry> remove(record_cache<Clock> &cache, const mdns_record_variant &record)
    {
        std::unique_lock lock(cache.m_mutex);
        auto removed = cache.m_store.remove(extract_name_type(record), record, Clock::now());
        lock.unlock();

        if (!removed.empty() && cache.m_options.on_expired)
        {
            auto callback_copy = removed;
            cache.m_options.on_expired(std::move(callback_copy));
        }
        return removed;
    }

    static std::size_t eviction_visits(const record_cache<Clock> &cache)
    {
        std::shared_lock lock(cache.m_mutex);
        return cache.m_store.order().visits();
    }

    static std::vector<cache_entry> eviction_order_for_test(const record_cache<Clock> &cache, const std::string &origin)
    {
        std::shared_lock lock(cache.m_mutex);
        auto now = Clock::now();
        std::vector<cache_entry> ordered;
        for(auto slot : cache.m_store.order().in_order(origin))
            ordered.push_back(to_cache_entry(slot->second, now));
        return ordered;
    }

    static void set_pinned(record_cache<Clock> &cache, pinned_predicate pinned)
    {
        std::unique_lock lock(cache.m_mutex);
        cache.m_pinned_cb = std::move(pinned);
    }
};

}

#endif

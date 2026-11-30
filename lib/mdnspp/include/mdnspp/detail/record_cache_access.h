#ifndef HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_ACCESS_H
#define HPP_GUARD_MDNSPP_DETAIL_RECORD_CACHE_ACCESS_H

#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_evict.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/record_cache.h"

#include <mutex>
#include <vector>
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

    static void set_pinned(record_cache<Clock> &cache, pinned_predicate pinned)
    {
        std::unique_lock lock(cache.m_mutex);
        cache.m_pinned_cb = std::move(pinned);
    }
};

}

#endif

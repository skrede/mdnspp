#ifndef HPP_GUARD_MDNSPP_CACHE_TARGET_SCAN_H
#define HPP_GUARD_MDNSPP_CACHE_TARGET_SCAN_H

#include "helpers.h"

#include "mdnspp/detail/record_cache_access.h"

#include <vector>
#include <variant>
#include <algorithm>

namespace {

inline std::vector<dns_name> scan_owners(const record_cache<clock_type> &cache, const dns_name &target,
                                         dns_type type)
{
    std::vector<dns_name> owners;
    for(const auto &entry : cache.snapshot())
    {
        const auto *ptr = std::get_if<record_ptr>(&entry.record);
        if(ptr && type == dns_type::ptr && ptr->ptr_name == target)
            owners.push_back(ptr->name);
        const auto *srv = std::get_if<record_srv>(&entry.record);
        if(srv && type == dns_type::srv && srv->srv_name == target)
            owners.push_back(srv->name);
    }
    std::ranges::sort(owners);
    auto duplicates = std::ranges::unique(owners);
    owners.erase(duplicates.begin(), duplicates.end());
    return owners;
}

inline std::vector<dns_name> indexed_owners(const record_cache<clock_type> &cache, const dns_name &target,
                                            dns_type type)
{
    auto owners = mdnspp::detail::record_cache_access<clock_type>::owners_targeting(cache, target, type);
    std::ranges::sort(owners);
    return owners;
}

inline void check_index_matches_scan(const record_cache<clock_type> &cache, const dns_name &target)
{
    INFO("target " << target);
    for(auto type : {dns_type::ptr, dns_type::srv})
        CHECK(indexed_owners(cache, target, type) == scan_owners(cache, target, type));
}

}

#endif

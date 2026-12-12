#ifndef HPP_GUARD_MDNSPP_CACHE_TARGET_SCAN_H
#define HPP_GUARD_MDNSPP_CACHE_TARGET_SCAN_H

#include "helpers.h"

#include "mdnspp/detail/record_cache_access.h"

#include <vector>
#include <variant>
#include <algorithm>

namespace {

inline std::vector<mdnspp::dns_name> scan_owners(const mdnspp::record_cache<clock_type> &cache,
                                                 const mdnspp::dns_name &target, mdnspp::dns_type type)
{
    std::vector<mdnspp::dns_name> owners;
    for(const auto &entry : cache.snapshot())
    {
        const auto *ptr = std::get_if<mdnspp::record_ptr>(&entry.record);
        if(ptr && type == mdnspp::dns_type::ptr && ptr->ptr_name == target)
            owners.push_back(ptr->name);
        const auto *srv = std::get_if<mdnspp::record_srv>(&entry.record);
        if(srv && type == mdnspp::dns_type::srv && srv->srv_name == target)
            owners.push_back(srv->name);
    }
    std::ranges::sort(owners);
    auto duplicates = std::ranges::unique(owners);
    owners.erase(duplicates.begin(), duplicates.end());
    return owners;
}

inline std::vector<mdnspp::dns_name> indexed_owners(const mdnspp::record_cache<clock_type> &cache,
                                                    const mdnspp::dns_name &target, mdnspp::dns_type type)
{
    auto owners = mdnspp::detail::record_cache_access<clock_type>::owners_targeting(cache, target, type);
    std::ranges::sort(owners);
    return owners;
}

inline void check_index_matches_scan(const mdnspp::record_cache<clock_type> &cache, const mdnspp::dns_name &target)
{
    INFO("target " << target);
    for(auto type : {mdnspp::dns_type::ptr, mdnspp::dns_type::srv})
        CHECK(indexed_owners(cache, target, type) == scan_owners(cache, target, type));
}

}

#endif

#ifndef HPP_GUARD_MDNSPP_DETAIL_CACHE_VALIDATE_H
#define HPP_GUARD_MDNSPP_DETAIL_CACHE_VALIDATE_H

#include "mdnspp/cache_options.h"

#include <chrono>
#include <algorithm>
#include <system_error>

namespace mdnspp::detail {

inline std::error_code validate_cache_options(const cache_options &opts) noexcept
{
    if(opts.goodbye_grace.count() <= 0 || opts.max_entries == 0 || opts.max_entries_per_origin == 0
       || opts.max_entries_per_rrset == 0 || opts.max_entries_per_origin > opts.max_entries)
        return std::make_error_code(std::errc::invalid_argument);
    return {};
}

inline void clamp_cache_options(cache_options &opts) noexcept
{
    const cache_options defaults;
    if(opts.goodbye_grace.count() <= 0)
        opts.goodbye_grace = defaults.goodbye_grace;
    if(opts.max_entries == 0)
        opts.max_entries = defaults.max_entries;
    if(opts.max_entries_per_origin == 0)
        opts.max_entries_per_origin = defaults.max_entries_per_origin;
    if(opts.max_entries_per_rrset == 0)
        opts.max_entries_per_rrset = defaults.max_entries_per_rrset;
    opts.max_entries_per_origin = (std::min)(opts.max_entries_per_origin, opts.max_entries);
}

}

#endif

#ifndef HPP_GUARD_MDNSPP_CACHE_OPTIONS_H
#define HPP_GUARD_MDNSPP_CACHE_OPTIONS_H

#include "mdnspp/cache_entry.h"

#include "mdnspp/detail/compat.h"

#include <chrono>
#include <vector>
#include <cstddef>

namespace mdnspp {

struct cache_options
{
    move_only_function<void(std::vector<cache_entry>)> on_expired{};
    move_only_function<void(const cache_entry &, std::vector<cache_entry>)> on_cache_flush{};
    move_only_function<void(std::vector<cache_entry>)> on_evicted{};
    std::chrono::seconds goodbye_grace{1};
    std::size_t max_entries{4096};
    std::size_t max_entries_per_origin{1024};
    std::size_t max_entries_per_rrset{32};
};

}

#endif

#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_CACHE_HOOKS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_CACHE_HOOKS_H

#include "mdnspp/cache_entry.h"
#include "mdnspp/cache_options.h"

#include <vector>
#include <utility>

namespace mdnspp::detail {

template <typename Expired>
cache_options wrap_cache_options(cache_options user, Expired &&on_expired)
{
    user.on_expired = [monitor = std::forward<Expired>(on_expired),
                       user_cb = std::move(user.on_expired)](std::vector<cache_entry> expired) mutable
    {
        monitor(expired);
        if(user_cb)
            user_cb(std::move(expired));
    };
    return user;
}

}

#endif

#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_CACHE_HOOKS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_CACHE_HOOKS_H

#include "mdnspp/cache_entry.h"
#include "mdnspp/cache_options.h"

#include <vector>
#include <utility>

namespace mdnspp::detail {

// The monitor handles a batch before the user's callback sees it.
template <typename Reconciler>
cache_options wrap_cache_options(cache_options user, Reconciler &reconciler)
{
    user.on_expired = [&reconciler, user_cb = std::move(user.on_expired)](std::vector<cache_entry> expired) mutable
    {
        reconciler.expire(expired);
        if(user_cb)
            user_cb(std::move(expired));
    };
    user.on_evicted = [&reconciler, user_cb = std::move(user.on_evicted)](std::vector<cache_entry> evicted) mutable
    {
        reconciler.evicted(evicted);
        if(user_cb)
            user_cb(std::move(evicted));
    };
    return user;
}

}

#endif

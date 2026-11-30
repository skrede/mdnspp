#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_CACHE_HOOKS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_CACHE_HOOKS_H

#include "mdnspp/detail/compat.h"

#include "mdnspp/cache_entry.h"
#include "mdnspp/cache_options.h"

#include <vector>
#include <cstddef>
#include <utility>

namespace mdnspp::detail {

template <typename Reconciler, typename Reconfirm>
move_only_function<void()> make_sweep_hook(Reconciler &reconciler, Reconfirm &reconfirm)
{
    return [&reconciler, &reconfirm]
    {
        reconciler.release_holds();
        reconfirm.on_sweep();
    };
}

template <typename Querier>
move_only_function<void(std::vector<std::vector<std::byte>>)> make_send_hook(Querier &querier)
{
    return [&querier](std::vector<std::vector<std::byte>> packets) { querier.chains().send(std::move(packets)); };
}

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

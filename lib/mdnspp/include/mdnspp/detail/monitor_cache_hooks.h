#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_CACHE_HOOKS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_CACHE_HOOKS_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/monitor_endings.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/cache_options.h"

#include <memory>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>

namespace mdnspp::detail {

// Each stage can reach a user callback that destroys the monitor, so the token is checked between stages.
template <typename Reconciler, typename Reconfirm, typename FollowUps>
move_only_function<void()> make_sweep_hook(Reconciler &reconciler, Reconfirm &reconfirm, FollowUps &follow_ups,
                                           const std::shared_ptr<bool> &alive)
{
    return [&reconciler, &reconfirm, &follow_ups, &alive]
    {
        const std::weak_ptr<bool> guard = alive;
        reconciler.release_holds();
        if(!guard.expired())
            reconfirm.on_sweep(guard);
        if(!guard.expired())
            follow_ups.on_sweep();
    };
}

template <typename FollowUps>
move_only_function<std::optional<typename FollowUps::time_point>()> make_due_hook(const FollowUps &follow_ups)
{
    return [&follow_ups] { return follow_ups.next_due(); };
}

template <typename Reconciler>
move_only_function<void(const dns_name &)> make_failed_hook(Reconciler &reconciler)
{
    return [&reconciler](const dns_name &instance) { reconciler.lose_unconfirmed(instance); };
}

template <typename Interest, typename FollowUps>
move_only_function<void(const dns_name &)> make_give_up_hook(Interest &interest, FollowUps &follow_ups)
{
    return [&interest, &follow_ups](const dns_name &instance) { give_up(interest, follow_ups, instance); };
}

template <typename Querier>
move_only_function<void(std::vector<std::vector<std::byte>>)> make_send_hook(Querier &querier)
{
    return [&querier](std::vector<std::vector<std::byte>> packets) { querier.chains().send(std::move(packets)); };
}

// A running monitor re-arms so that a long backoff deadline does not sleep past the new fire point.
template <typename Querier, typename Loop>
move_only_function<void(const dns_name &, uint32_t)> make_refresh_hook(Querier &querier,
                                                                      const std::unique_ptr<Loop> &loop)
{
    return [&querier, &loop](const dns_name &instance, uint32_t wire_ttl)
    {
        if(querier.rebuild_refresh(instance, wire_ttl) && loop)
            querier.arm();
    };
}

template <typename Querier, typename Loop>
move_only_function<void(const dns_name &, const dns_name &, uint32_t)>
make_ptr_refresh_hook(Querier &querier, const std::unique_ptr<Loop> &loop)
{
    return [&querier, &loop](const dns_name &type, const dns_name &instance, uint32_t wire_ttl)
    {
        if(querier.rebuild_ptr_refresh(type, instance, wire_ttl) && loop)
            querier.arm();
    };
}

template <typename Querier, typename Loop>
move_only_function<void()> make_wake_hook(Querier &querier, const std::unique_ptr<Loop> &loop)
{
    return [&querier, &loop]
    {
        if(loop)
            querier.arm();
    };
}

template <typename Querier>
move_only_function<void(const dns_name &)> make_forget_hook(Querier &querier)
{
    return [&querier](const dns_name &instance) { querier.forget_refresh(instance); };
}

template <typename Querier>
move_only_function<void(const dns_name &)> make_ptr_forget_hook(Querier &querier)
{
    return [&querier](const dns_name &instance) { querier.forget_ptr_refresh(instance); };
}

// The monitor handles a batch before the user's callback sees it; the user's callback lives in the cache, so it is not
// called once handling the batch destroyed the monitor.
template <typename Reconciler>
cache_options wrap_cache_options(cache_options user, Reconciler &reconciler, const std::shared_ptr<bool> &alive)
{
    user.on_expired = [&reconciler, token = std::weak_ptr<bool>(alive),
                       user_cb = std::move(user.on_expired)](std::vector<cache_entry> expired) mutable
    {
        // NOLINTNEXTLINE(performance-unnecessary-copy-initialization): expire() may destroy this closure and its token
        const std::weak_ptr<bool> guard = token;
        reconciler.expire(expired);
        if(!guard.expired() && user_cb)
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

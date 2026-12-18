#ifndef HPP_GUARD_MDNSPP_DEFAULT_DEFAULT_TIMER_H
#define HPP_GUARD_MDNSPP_DEFAULT_DEFAULT_TIMER_H

// Holds the out-of-line definitions of default_context::compute_next_timeout_ms and fire_expired_timers, which
// dereference default_timer; include this header rather than default_context.h alone.

#include "mdnspp/default/default_context.h"

#include "mdnspp/policy.h"

#include "mdnspp/detail/compat.h"

#include <chrono>
#include <limits>
#include <vector>
#include <cstdint>
#include <utility>
#include <algorithm>
#include <system_error>

namespace mdnspp {

class default_timer
{
public:
    explicit default_timer(default_context &ctx)
        : m_ctx{ctx}
        , m_deadline{}
        , m_pending_cb{}
    {
    }

    explicit default_timer(default_context &ctx, std::error_code &)
        : default_timer(ctx)
    {
    }

    ~default_timer()
    {
        m_ctx.deregister_timer(this);
        abort_pending();
    }

    default_timer(const default_timer &) = delete;
    default_timer &operator=(const default_timer &) = delete;
    default_timer(default_timer &&) = delete;
    default_timer &operator=(default_timer &&) = delete;

    void expires_after(std::chrono::milliseconds dur)
    {
        abort_pending();
        m_deadline = std::chrono::steady_clock::now() + dur;
        m_ctx.register_timer(this);
    }

    void async_wait(detail::move_only_function<void(std::error_code)> handler)
    {
        m_pending_cb = std::move(handler);
    }

    void cancel()
    {
        m_ctx.deregister_timer(this);
        abort_pending();
    }

    void fire_if_expired()
    {
        if(m_pending_cb && std::chrono::steady_clock::now() >= m_deadline)
        {
            auto h = std::exchange(m_pending_cb, nullptr);
            h(std::error_code{});
        }
    }

    std::chrono::steady_clock::time_point deadline() const noexcept
    {
        return m_deadline;
    }

    bool has_pending() const noexcept
    {
        return m_pending_cb != nullptr;
    }

private:
    default_context &m_ctx;
    std::chrono::steady_clock::time_point m_deadline;
    detail::move_only_function<void(std::error_code)> m_pending_cb;

    void abort_pending()
    {
        if(!m_pending_cb)
            return;
        m_ctx.post([handler = std::exchange(m_pending_cb, nullptr)]() mutable
        {
            handler(std::make_error_code(std::errc::operation_canceled));
        });
    }
};

static_assert(timer_like<default_timer>, "default_timer must satisfy timer_like — check expires_after/async_wait/cancel");

inline int default_context::compute_next_timeout_ms(std::chrono::steady_clock::time_point now) const
{
    m_owner.assert_current();
    int min_ms = -1; // -1 = no pending timer, poll blocks indefinitely
    for(const default_timer *t : m_timers)
    {
        if(!t->has_pending())
            continue;

        const auto diff = std::chrono::ceil<std::chrono::milliseconds>(
            t->deadline() - now);

        const int64_t raw = diff.count();
        const int ms = static_cast<int>(std::clamp<int64_t>(raw, 0, (std::numeric_limits<int>::max)()));

        if(min_ms < 0 || ms < min_ms)
            min_ms = ms;
    }
    return min_ms;
}

inline void default_context::fire_expired_timers()
{
    m_owner.assert_current();
    const auto now = std::chrono::steady_clock::now();
    const bool any_due = std::ranges::any_of(m_timers, [now](const default_timer *t)
    {
        return t->has_pending() && now >= t->deadline();
    });
    if(!any_due)
        return;
    // A handler may destroy or register timers, so each snapshot entry is re-checked before dispatch.
    const std::vector<default_timer *> timers = m_timers;
    for(default_timer *t : timers)
        if(std::ranges::find(m_timers, t) != m_timers.end())
            t->fire_if_expired();
}

}

#endif

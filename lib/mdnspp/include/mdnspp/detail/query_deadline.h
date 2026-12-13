#ifndef HPP_GUARD_MDNSPP_DETAIL_QUERY_DEADLINE_H
#define HPP_GUARD_MDNSPP_DETAIL_QUERY_DEADLINE_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/recv_loop.h"

#include "mdnspp/policy.h"
#include "mdnspp/mdns_error.h"

#include <atomic>
#include <chrono>
#include <memory>
#include <system_error>

namespace mdnspp::detail {

inline bool query_duration_in_range(std::chrono::milliseconds duration) noexcept
{
    return duration.count() > 0 && duration <= infinite_silence_timeout;
}

// The limit is the receive loop's stand-in for no timeout; a longer wait could overflow a nanosecond steady clock.
inline std::error_code validate_query_durations(std::chrono::milliseconds silence_timeout,
                                                std::chrono::milliseconds max_duration) noexcept
{
    if(query_duration_in_range(silence_timeout) && query_duration_in_range(max_duration))
        return {};
    return make_error_code(mdns_error::invalid_argument);
}

template <policy_like P>
class query_deadline
{
public:
    using executor_type = typename P::executor_type;
    using timer_type = typename P::timer_type;

    query_deadline(executor_type ex, const std::atomic<bool> &stopped, const std::shared_ptr<bool> &alive)
        : m_timer(ex)
        , m_stopped(stopped)
        , m_alive(alive)
    {
    }

    query_deadline(const query_deadline &) = delete;
    query_deadline &operator=(const query_deadline &) = delete;
    query_deadline(query_deadline &&) = delete;
    query_deadline &operator=(query_deadline &&) = delete;
    ~query_deadline() = default;

    const timer_type &timer() const noexcept { return m_timer; }
    timer_type &timer() noexcept { return m_timer; }

    void start(std::chrono::milliseconds duration, move_only_function<void()> on_expired)
    {
        m_timer.expires_after(duration);
        m_timer.async_wait(
            [this, guard = std::weak_ptr<bool>(m_alive), expired = std::move(on_expired)](std::error_code ec) mutable
            {
                if(ec || !guard.lock() || m_stopped.load(std::memory_order_acquire))
                    return;
                expired();
            });
    }

    void cancel() { m_timer.cancel(); }

private:
    timer_type m_timer;
    const std::atomic<bool> &m_stopped;
    const std::shared_ptr<bool> &m_alive;
};

}

#endif

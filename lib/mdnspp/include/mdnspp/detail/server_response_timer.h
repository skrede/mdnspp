#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_RESPONSE_TIMER_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_RESPONSE_TIMER_H

#include "mdnspp/policy.h"

#include <chrono>
#include <memory>
#include <cstdint>
#include <utility>
#include <system_error>

namespace mdnspp::detail {

// The timer that probing and announcing share. A backend may queue a completion before a re-arm or cancel and still
// report success for it, so a completion counts only in the round it was armed in, and only while the server lives.
template <policy_like P>
class server_response_timer
{
public:
    using timer_type = typename P::timer_type;

    server_response_timer(typename P::executor_type ex, const std::shared_ptr<bool> &alive)
        : m_round(0)
        , m_timer(ex)
        , m_alive(alive)
    {
    }

    timer_type &timer() noexcept { return m_timer; }
    const timer_type &timer() const noexcept { return m_timer; }

    template <typename Handler>
    void arm(std::chrono::milliseconds delay, Handler handler)
    {
        forget_pending();
        m_timer.expires_after(delay);
        m_timer.async_wait([this, round = m_round, guard = std::weak_ptr<bool>(m_alive),
                            handler = std::move(handler)](std::error_code ec) mutable
        {
            if(!ec && !guard.expired() && round == m_round)
                handler();
        });
    }

    void cancel()
    {
        forget_pending();
        m_timer.cancel();
    }

    void forget_pending() { ++m_round; }

private:
    uint32_t m_round;
    timer_type m_timer;
    const std::shared_ptr<bool> &m_alive;
};

}

#endif

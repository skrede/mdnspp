#ifndef HPP_GUARD_MDNSPP_INPROC_INPROC_TIMER_H
#define HPP_GUARD_MDNSPP_INPROC_INPROC_TIMER_H

#include "mdnspp/inproc/inproc_executor.h"

#include "mdnspp/detail/compat.h"

#include <chrono>
#include <utility>
#include <system_error>

namespace mdnspp::inproc {

template <typename Clock = std::chrono::steady_clock>
class inproc_timer : public inproc_timer_base<Clock>
{
public:
    explicit inproc_timer(inproc_executor<Clock> &ex)
        : m_active{false}
        , m_exec(ex)
        , m_expiry{}
        , m_pending_cb()
    {
        m_exec.register_timer(*this);
    }

    explicit inproc_timer(inproc_executor<Clock> &ex, std::error_code &)
        : inproc_timer(ex)
    {
    }

    ~inproc_timer() override
    {
        m_exec.deregister_timer(*this);
        abort_pending();
    }

    inproc_timer(const inproc_timer &) = delete;
    inproc_timer &operator=(const inproc_timer &) = delete;
    inproc_timer(inproc_timer &&) = delete;
    inproc_timer &operator=(inproc_timer &&) = delete;

    void expires_after(std::chrono::milliseconds d)
    {
        abort_pending();
        m_expiry = Clock::now() + d;
        m_active = true;
    }

    void async_wait(detail::move_only_function<void(std::error_code)> handler)
    {
        m_pending_cb = std::move(handler);
    }

    void cancel()
    {
        abort_pending();
        m_active = false;
    }

    bool try_fire(typename Clock::time_point now) override
    {
        if(!m_active || !m_pending_cb)
            return false;
        if(now < m_expiry)
            return false;

        m_active = false;
        auto h = std::exchange(m_pending_cb, nullptr);
        h(std::error_code{});
        return true;
    }

    bool has_pending() const noexcept { return m_pending_cb != nullptr; }
    typename Clock::time_point expiry() const noexcept { return m_expiry; }

private:
    bool m_active;
    inproc_executor<Clock> &m_exec;
    typename Clock::time_point m_expiry;
    detail::move_only_function<void(std::error_code)> m_pending_cb;

    void abort_pending()
    {
        if(!m_pending_cb)
            return;
        m_exec.post([handler = std::exchange(m_pending_cb, nullptr)]() mutable
        {
            handler(std::make_error_code(std::errc::operation_canceled));
        });
    }
};

}

#endif

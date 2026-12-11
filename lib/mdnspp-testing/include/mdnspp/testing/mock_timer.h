#ifndef HPP_GUARD_MDNSPP_TESTING_MOCK_TIMER_H
#define HPP_GUARD_MDNSPP_TESTING_MOCK_TIMER_H

#include "mdnspp/testing/mock_executor.h"

#include "mdnspp/detail/compat.h"

#include <chrono>
#include <cstdint>
#include <utility>
#include <system_error>

namespace mdnspp::testing {

class mock_timer
{
public:
    explicit mock_timer(mock_executor &ex)
        : m_pending_handler{}
        , m_last_duration{0}
        , m_cancel_count{0}
        , m_ex{ex}
    {
    }

    explicit mock_timer(mock_executor &ex, std::error_code &)
        : mock_timer(ex)
    {
    }

    ~mock_timer()
    {
        abort_pending();
    }

    mock_timer(const mock_timer &) = delete;
    mock_timer &operator=(const mock_timer &) = delete;
    mock_timer(mock_timer &&) = delete;
    mock_timer &operator=(mock_timer &&) = delete;

    // expires_after, cancel and destruction post a pending wait's aborted completion through the executor.
    void expires_after(std::chrono::milliseconds d)
    {
        abort_pending();
        m_last_duration = d;
        m_cancel_count++;
    }

    void async_wait(detail::move_only_function<void(std::error_code)> handler)
    {
        m_pending_handler = std::move(handler);
    }

    void cancel()
    {
        abort_pending();
        m_cancel_count++;
    }

    void fire()
    {
        if(m_pending_handler)
        {
            auto h = std::exchange(m_pending_handler, nullptr);
            h(std::error_code{});
        }
    }

    // Models a backend that posts completions: one queued before a re-arm still reports success, and a later
    // expires_after or cancel no longer reaches it.
    detail::move_only_function<void()> expire()
    {
        auto h = std::exchange(m_pending_handler, nullptr);
        if(!h)
            return {};
        return [h = std::move(h)]() mutable { h(std::error_code{}); };
    }

    int32_t cancel_count() const { return m_cancel_count; }
    bool has_pending() const { return m_pending_handler != nullptr; }
    std::chrono::milliseconds last_duration() const { return m_last_duration; }

private:
    detail::move_only_function<void(std::error_code)> m_pending_handler;
    std::chrono::milliseconds m_last_duration;
    int32_t m_cancel_count;
    mock_executor &m_ex;

    void abort_pending()
    {
        if(!m_pending_handler)
            return;
        m_ex.post([handler = std::exchange(m_pending_handler, nullptr)]() mutable
        {
            handler(std::make_error_code(std::errc::operation_canceled));
        });
    }
};

}

#endif

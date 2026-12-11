#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_LIFECYCLE_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_LIFECYCLE_H

#include "mdnspp/detail/compat.h"

#include "mdnspp/callback_types.h"

#include <mutex>
#include <atomic>
#include <utility>
#include <system_error>

namespace mdnspp::detail {

class server_lifecycle
{
public:
    server_lifecycle()
        : m_on_ready()
        , m_on_completion()
        , m_finished_cb()
        , m_mutex()
        , m_started(false)
        , m_finished(false)
    {
    }

    std::error_code claim_start(const std::atomic<bool> &stopped) noexcept
    {
        if(stopped.load(std::memory_order_acquire))
            return std::make_error_code(std::errc::invalid_argument);
        if(m_started.exchange(true, std::memory_order_acq_rel))
            return std::make_error_code(std::errc::operation_in_progress);
        return {};
    }

    static move_only_function<void()> ready_then_done(server_completion_handler ready, server_completion_handler done,
                                                      std::error_code ec)
    {
        if(!ready && !done)
            return {};
        return [ready = std::move(ready), done = std::move(done), ec]() mutable
        {
            if(ready)
                ready(ec);
            if(done)
                done(ec);
        };
    }

    void arm(server_completion_handler on_ready, server_completion_handler on_done)
    {
        if(on_ready)
            m_on_ready = std::move(on_ready);
        if(on_done)
            m_on_completion = std::move(on_done);
    }

    bool complete_ready(std::error_code ec)
    {
        auto h = std::exchange(m_on_ready, nullptr);
        if(h)
            h(ec);
        return static_cast<bool>(h);
    }

    void complete_done(std::error_code ec)
    {
        if(auto h = std::exchange(m_on_completion, nullptr); h)
            h(ec);
        finish();
    }

    // Finishes at once, so a retirement waiting on this lifecycle proceeds before the returned completions run.
    move_only_function<void()> take_pending(std::error_code ec)
    {
        auto ready = std::exchange(m_on_ready, nullptr);
        auto done = std::exchange(m_on_completion, nullptr);
        finish();
        return ready_then_done(std::move(ready), std::move(done), ec);
    }

    // The retirement destroys a server once finished() reads true under this lock, so the notification runs from a
    // local after the unlock.
    bool finished() const
    {
        std::lock_guard lock(m_mutex);
        return m_finished;
    }

    // Moves from the notification only when it stores it: once finished the caller keeps it and, if it holds a lock,
    // runs it after releasing that lock.
    bool when_finished(move_only_function<void()> &notify)
    {
        std::lock_guard lock(m_mutex);
        if(m_finished)
            return false;
        m_finished_cb = std::move(notify);
        return true;
    }

private:
    server_completion_handler m_on_ready;
    server_completion_handler m_on_completion;
    move_only_function<void()> m_finished_cb;
    mutable std::mutex m_mutex;
    std::atomic<bool> m_started;
    bool m_finished;

    void finish()
    {
        move_only_function<void()> notify;
        {
            std::lock_guard lock(m_mutex);
            notify = std::exchange(m_finished_cb, nullptr);
            m_finished = true;
        }
        if(notify)
            notify();
    }
};

}

#endif

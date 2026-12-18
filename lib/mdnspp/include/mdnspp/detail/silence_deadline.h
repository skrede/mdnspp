#ifndef HPP_GUARD_MDNSPP_DETAIL_SILENCE_DEADLINE_H
#define HPP_GUARD_MDNSPP_DETAIL_SILENCE_DEADLINE_H

#include <chrono>
#include <cstdint>

namespace mdnspp::detail {

// A relevant packet moves the deadline without touching the armed timer wait, since every cancel posts work; a wait
// that ends before the moved deadline resumes for the rest.
template <typename Clock>
class silence_deadline
{
    // owed: the silence is due but a receive backoff holds the timer.
    // extended: the deadline moved past the end of the armed wait.
    enum class state : uint8_t
    {
        idle,
        owed,
        armed,
        extended,
    };

public:
    explicit silence_deadline(std::chrono::milliseconds timeout)
        : m_state(state::idle)
        , m_timeout(timeout)
        , m_deadline()
    {
    }

    // true when no wait is armed, so the caller arms one for timeout().
    bool restart()
    {
        const auto deadline = Clock::now() + m_timeout;
        const bool moved = deadline > m_deadline;
        m_deadline = deadline;
        if(!armed())
            return true;
        if(moved)
            m_state = state::extended;
        return false;
    }

    void arm() { m_state = state::armed; }

    void suspend()
    {
        if(m_state != state::idle)
            m_state = state::owed;
    }

    // The armed wait ended with success: the time still to wait, or zero once the silence is due.
    std::chrono::milliseconds expire()
    {
        const std::chrono::milliseconds rest = remaining();
        if(m_state == state::extended && rest > std::chrono::milliseconds::zero())
            return rest;
        m_state = state::idle;
        return std::chrono::milliseconds::zero();
    }

    std::chrono::milliseconds remaining() const
    {
        const auto now = Clock::now();
        if(m_deadline <= now)
            return std::chrono::milliseconds::zero();
        return std::chrono::ceil<std::chrono::milliseconds>(m_deadline - now);
    }

    bool armed() const { return m_state == state::armed || m_state == state::extended; }

    bool owed() const { return m_state == state::owed; }

    std::chrono::milliseconds timeout() const { return m_timeout; }

private:
    state m_state;
    std::chrono::milliseconds m_timeout;
    typename Clock::time_point m_deadline;
};

}

#endif

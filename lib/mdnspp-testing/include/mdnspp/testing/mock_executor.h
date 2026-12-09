#ifndef HPP_GUARD_MDNSPP_TESTING_MOCK_EXECUTOR_H
#define HPP_GUARD_MDNSPP_TESTING_MOCK_EXECUTOR_H

#include "mdnspp/detail/compat.h"

#include <deque>
#include <mutex>
#include <utility>

namespace mdnspp::testing {

struct mock_executor
{
    std::deque<detail::move_only_function<void()>> m_posted;
    std::mutex m_mutex;

    void post(detail::move_only_function<void()> fn)
    {
        std::lock_guard lock{m_mutex};
        m_posted.push_back(std::move(fn));
    }

    void drain_posted()
    {
        while (detail::move_only_function<void()> fn = pop())
            fn();
    }

private:
    detail::move_only_function<void()> pop()
    {
        std::lock_guard lock{m_mutex};
        if (m_posted.empty())
            return {};
        detail::move_only_function<void()> fn = std::move(m_posted.front());
        m_posted.pop_front();
        return fn;
    }
};

}

#endif

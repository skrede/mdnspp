#ifndef HPP_GUARD_MDNSPP_DETAIL_STOP_RELAY_H
#define HPP_GUARD_MDNSPP_DETAIL_STOP_RELAY_H

#include "mdnspp/detail/compat.h"

#include <mutex>
#include <utility>

namespace mdnspp::detail {

// The lock is held across the stop function so that detach() waits for an in-flight request; the stop function
// must therefore only queue work (P::post), never destroy its peer inline.
class stop_relay
{
public:
    stop_relay()
        : m_mutex{}
        , m_stop_cb{}
    {
    }

    void attach(move_only_function<void()> stop)
    {
        std::lock_guard lock{m_mutex};
        m_stop_cb = std::move(stop);
    }

    void request()
    {
        std::lock_guard lock{m_mutex};
        if(m_stop_cb)
            m_stop_cb();
    }

    void detach()
    {
        std::lock_guard lock{m_mutex};
        m_stop_cb = {};
    }

private:
    std::mutex m_mutex;
    move_only_function<void()> m_stop_cb;
};

}

#endif

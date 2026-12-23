#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_STATE_ACCESS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_STATE_ACCESS_H

#include <cstddef>

namespace mdnspp::detail {

template <typename Clock>
class monitor_reconciler;

template <typename Clock>
struct monitor_state_access
{
    static std::size_t published(const monitor_reconciler<Clock> &reconciler)
    {
        return reconciler.m_published.size();
    }

    static std::size_t holds(const monitor_reconciler<Clock> &reconciler) { return reconciler.m_holds.size(); }
};

}

#endif

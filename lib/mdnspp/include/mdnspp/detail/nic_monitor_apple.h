#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_MONITOR_APPLE_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_MONITOR_APPLE_H

#include "mdnspp/basic_nic_monitor.h"

#if defined(__APPLE__) && defined(MDNSPP_HAS_NW_PATH_MONITOR)

#include <Network/Network.h>

#include <memory>
#include <system_error>

namespace mdnspp {

namespace detail {

inline void attach_serial_queue(nw_path_monitor_t monitor, void *&queue, void *&cancelled)
{
    auto *serial = dispatch_queue_create("mdnspp.nic_monitor", DISPATCH_QUEUE_SERIAL);
    auto *signal = dispatch_semaphore_create(0);
    queue = static_cast<void *>(serial);
    cancelled = static_cast<void *>(signal);
    nw_path_monitor_set_queue(monitor, serial);
    nw_path_monitor_set_cancel_handler(monitor, ^{ dispatch_semaphore_signal(signal); });
}

}

// Updates run on a private serial queue and stop() waits for the cancel handler, after which Network.framework runs
// no further update block, so no block outlives stop().
template <policy_like P>
bool basic_nic_monitor<P>::start_native_backend()
{
    auto *monitor = nw_path_monitor_create();
    if(!monitor)
        return false;
    m_path_monitor = static_cast<void *>(monitor);
    detail::attach_serial_queue(monitor, m_path_queue, m_path_cancelled);

    executor_type ex = m_executor;
    auto weak = std::weak_ptr<bool>(m_alive);
    auto *self = this;
    nw_path_monitor_set_update_handler(monitor, ^(nw_path_t /*path*/)
    {
        P::post(ex, [self, weak]
        {
            if(weak.expired()) return;
            std::error_code ec;
            auto interfaces = enumerate_interfaces(ec);
            if(!ec)
                self->apply_diff(std::move(interfaces));
        });
    });

    nw_path_monitor_start(monitor);
    return true;
}

template <policy_like P>
void basic_nic_monitor<P>::stop_native_backend()
{
    if(!m_path_monitor)
        return;
    auto *cancelled = static_cast<dispatch_semaphore_t>(m_path_cancelled);
    nw_path_monitor_cancel(static_cast<nw_path_monitor_t>(m_path_monitor));
    dispatch_semaphore_wait(cancelled, DISPATCH_TIME_FOREVER);
    nw_release(static_cast<nw_path_monitor_t>(m_path_monitor));
    dispatch_release(static_cast<dispatch_queue_t>(m_path_queue));
    dispatch_release(cancelled);
    m_path_monitor = nullptr;
    m_path_queue = nullptr;
    m_path_cancelled = nullptr;
}

}

#endif

#endif

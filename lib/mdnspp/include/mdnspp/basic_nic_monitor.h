#ifndef HPP_GUARD_MDNSPP_BASIC_NIC_MONITOR_H
#define HPP_GUARD_MDNSPP_BASIC_NIC_MONITOR_H

#include "mdnspp/policy.h"
#include "mdnspp/network_interface.h"
#include "mdnspp/nic_group_options.h"

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/nic_diff.h"
#include "mdnspp/detail/nic_tracker.h"

// The Linux netlink members need detail::native_socket_t and detail::invalid_socket.
#ifdef __linux__
#include "mdnspp/default/default_context.h"
#endif

#include <atomic>
#include <memory>
#include <vector>
#include <system_error>

namespace mdnspp {

template <policy_like P>
class basic_nic_monitor
{
#ifdef _WIN32
    struct thunk;
#endif

public:
    using executor_type = typename P::executor_type;
    using timer_type    = typename P::timer_type;

    basic_nic_monitor(const basic_nic_monitor &) = delete;
    basic_nic_monitor &operator=(const basic_nic_monitor &) = delete;
    basic_nic_monitor(basic_nic_monitor &&) = delete;
    basic_nic_monitor &operator=(basic_nic_monitor &&) = delete;

    explicit basic_nic_monitor(executor_type ex, nic_monitor_options opts = {})
        : m_alive(std::make_shared<bool>(true))
        , m_executor(ex)
        , m_timer(ex)
        , m_stopped(true)
        , m_opts(std::move(opts))
        , m_tracker(m_opts.enumerator)
#ifdef __linux__
        , m_nl_fd(detail::invalid_socket)
        , m_nl_timer(m_executor)
#elif defined(__APPLE__)
        , m_path_monitor(nullptr), m_path_queue(nullptr), m_path_cancelled(nullptr)
#elif defined(_WIN32)
        , m_change_handle(nullptr)
#endif
    {
    }

    ~basic_nic_monitor()
    {
        stop();
    }

    void on_added(move_only_function<void(const network_interface &)> cb)
    {
        auto weak = std::weak_ptr<bool>(m_alive);
        P::post(m_executor, [this, weak, cb = std::move(cb)]() mutable
        {
            if(weak.expired()) return;
            m_added_cb = std::move(cb);
        });
    }

    void on_removed(move_only_function<void(const network_interface &)> cb)
    {
        auto weak = std::weak_ptr<bool>(m_alive);
        P::post(m_executor, [this, weak, cb = std::move(cb)]() mutable
        {
            if(weak.expired()) return;
            m_removed_cb = std::move(cb);
        });
    }

    void start()
    {
        if(!m_stopped.exchange(false, std::memory_order_acq_rel))
            return;

        if(m_opts.enumerator || !start_native_backend())
            schedule_poll();
        post_refresh();
    }

    void stop()
    {
        if(m_stopped.exchange(true, std::memory_order_acq_rel))
            return;

        m_timer.cancel();
        stop_native_backend();

        // Expires the weak_ptrs held by callbacks already posted.
        m_alive = std::make_shared<bool>(true);
    }

    std::vector<network_interface> current() const
    {
        return m_tracker.current();
    }

private:
    std::shared_ptr<bool> m_alive;
    executor_type m_executor;
    timer_type m_timer;
    std::atomic<bool> m_stopped;
    nic_monitor_options m_opts;
    move_only_function<void(const network_interface &)> m_added_cb;
    move_only_function<void(const network_interface &)> m_removed_cb;
    detail::nic_tracker m_tracker;
#ifdef __linux__
    detail::native_socket_t m_nl_fd;
    timer_type m_nl_timer;
#elif defined(__APPLE__)
    void *m_path_monitor; // nw_path_monitor_t, opaque until the backend unit
    void *m_path_queue; // dispatch_queue_t
    void *m_path_cancelled; // dispatch_semaphore_t, signaled by the cancel handler
#elif defined(_WIN32)
    void *m_change_handle; // HANDLE, opaque until the backend unit
    std::weak_ptr<bool> m_weak_for_callback;
#endif

    void apply_diff(std::vector<network_interface> new_list)
    {
        post_changes(m_tracker.update(std::move(new_list)));
    }

    void post_changes(std::vector<detail::nic_change> changes)
    {
        auto weak = std::weak_ptr<bool>(m_alive);
        for(auto &change : changes)
            post_change(std::move(change), weak);
    }

    // Posted because on_added and on_removed install their callbacks by posting, and read after the backend is armed
    // so that a change between the constructor's enumeration and the arming cannot be missed.
    void post_refresh()
    {
        P::post(m_executor, [this, weak = std::weak_ptr<bool>(m_alive)]
        {
            if(weak.expired()) return;
            post_changes(m_tracker.refresh());
        });
    }

    void post_change(detail::nic_change change, const std::weak_ptr<bool> &weak)
    {
        if(!callback_for(change.kind))
            return;
        P::post(m_executor, [this, weak, change = std::move(change)]
        {
            if(weak.expired()) return;
            callback_for(change.kind)(change.iface);
        });
    }

    move_only_function<void(const network_interface &)> &callback_for(detail::nic_change_kind kind)
    {
        return kind == detail::nic_change_kind::removed ? m_removed_cb : m_added_cb;
    }

    void schedule_poll()
    {
        if(m_stopped.load(std::memory_order_acquire))
            return;

        m_timer.expires_after(m_opts.poll_interval);
        auto weak = std::weak_ptr<bool>(m_alive);
        m_timer.async_wait([this, weak](std::error_code ec)
        {
            if(ec || weak.expired()) return;
            post_changes(m_tracker.refresh());
            schedule_poll();
        });
    }

    bool start_native_backend();

    void stop_native_backend();

#ifdef __linux__
    void arm_netlink_poll();
#endif
};

}

#include "mdnspp/detail/nic_monitor_backends.h"

#endif

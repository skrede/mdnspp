#ifndef HPP_GUARD_MDNSPP_BASIC_NIC_GROUP_H
#define HPP_GUARD_MDNSPP_BASIC_NIC_GROUP_H

#include "mdnspp/policy.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/basic_observer.h"
#include "mdnspp/resolved_service.h"
#include "mdnspp/basic_nic_monitor.h"
#include "mdnspp/network_interface.h"
#include "mdnspp/nic_group_options.h"
#include "mdnspp/basic_service_server.h"
#include "mdnspp/basic_service_monitor.h"

#include "mdnspp/detail/peer_traits.h"
#include "mdnspp/detail/nic_group_seed.h"
#include "mdnspp/detail/nic_group_slots.h"
#include "mdnspp/detail/nic_group_start.h"
#include "mdnspp/detail/sibling_records.h"
#include "mdnspp/detail/nic_group_errors.h"
#include "mdnspp/detail/nic_group_builder.h"
#include "mdnspp/detail/nic_group_collect.h"
#include "mdnspp/detail/nic_group_watches.h"

#include <mutex>
#include <atomic>
#include <memory>
#include <vector>
#include <utility>
#include <string_view>
#include <system_error>

namespace mdnspp {

template <policy_like P, template <typename...> class... Peers>
class basic_nic_group
{
public:
    using executor_type = typename P::executor_type;

    basic_nic_group(const basic_nic_group &) = delete;
    basic_nic_group &operator=(const basic_nic_group &) = delete;
    basic_nic_group(basic_nic_group &&) = delete;
    basic_nic_group &operator=(basic_nic_group &&) = delete;

    explicit basic_nic_group(executor_type ex,
                             basic_nic_group_options<P> grp_opts,
                             std::vector<typename detail::peer_traits<Peers, P>::options_type>... peer_opts)
        : m_alive(std::make_shared<bool>(true))
        , m_executor(ex)
        , m_grp_opts(std::move(grp_opts))
        , m_monitor(ex, std::move(m_grp_opts.monitor_opts))
        , m_stopped(true)
        , m_siblings(std::make_shared<detail::sibling_records>())
        , m_builder(ex, m_grp_opts, m_siblings, std::move(peer_opts)...)
        , m_slots(ex)
        , m_faults(m_mutex, m_executor, m_alive, m_slots, m_grp_opts)
        , m_seed(m_grp_opts, m_builder, m_slots, m_watches, m_faults)
    {
    }

    ~basic_nic_group()
    {
        stop();
    }

    void start()
    {
        if(!m_stopped.exchange(false, std::memory_order_acq_rel))
            return;

        auto weak = std::weak_ptr<bool>(m_alive);
        watch_nic_changes(weak);
        m_monitor.start();
        P::post(m_executor, [this, weak]
        {
            if(weak.expired()) return;
            for(const auto &nic : m_monitor.current())
            {
                add_interface(nic, weak);
                if(weak.expired()) return;
            }
        });
    }

    void stop()
    {
        if(m_stopped.exchange(true, std::memory_order_acq_rel))
            return;

        m_monitor.stop();

        {
            std::lock_guard lock(m_mutex);
            m_slots.retire_all();
        }

        m_alive.reset();
        m_alive = std::make_shared<bool>(true);
    }

    std::vector<resolved_service> services() const
        requires ((detail::peer_traits<Peers, P>::provides_services || ...))
    {
        std::lock_guard lock(m_mutex);
        return detail::collect_services(m_slots, m_grp_opts.dedup);
    }

    void watch(std::string_view service_type, std::error_code &ec)
        requires ((detail::peer_traits<Peers, P>::provides_services || ...))
    {
        ec = m_watches.add(service_type, m_slots, m_mutex);
    }

    void watch(std::string_view service_type)
        requires ((detail::peer_traits<Peers, P>::provides_services || ...))
    {
        detail::throw_on_error(m_watches.add(service_type, m_slots, m_mutex));
    }

    void unwatch(std::string_view service_type, std::error_code &ec)
        requires ((detail::peer_traits<Peers, P>::provides_services || ...))
    {
        ec = m_watches.remove(service_type, m_slots, m_mutex);
    }

    void unwatch(std::string_view service_type)
        requires ((detail::peer_traits<Peers, P>::provides_services || ...))
    {
        detail::throw_on_error(m_watches.remove(service_type, m_slots, m_mutex));
    }

private:
    std::shared_ptr<bool> m_alive;
    executor_type m_executor;
    basic_nic_group_options<P> m_grp_opts;
    basic_nic_monitor<P> m_monitor;
    std::atomic<bool> m_stopped;
    mutable std::mutex m_mutex;
    std::shared_ptr<detail::sibling_records> m_siblings;
    detail::nic_group_builder<P, Peers...> m_builder;
    detail::nic_group_slots<P, Peers...> m_slots;
    detail::nic_group_watches m_watches;
    detail::nic_group_faults<P, Peers...> m_faults;
    detail::nic_group_seed<P, Peers...> m_seed;

    void watch_nic_changes(const std::weak_ptr<bool> &weak)
    {
        m_monitor.on_added([this, weak](const network_interface &nic)
        {
            if(!weak.expired())
                add_interface(nic, weak);
        });

        m_monitor.on_removed([this, weak](const network_interface &nic)
        {
            if(weak.expired()) return;
            std::lock_guard lock(m_mutex);
            m_slots.remove(nic.index);
        });
    }

    // The user's callbacks run without the lock, and each of them may stop the group.
    void add_interface(const network_interface &nic, const std::weak_ptr<bool> &weak)
    {
        const auto planned = m_seed.plan(nic);
        if(!planned || weak.expired())
            return;
        for(const auto &[ec, context] : build(*planned))
        {
            if(weak.expired())
                return;
            if(m_grp_opts.on_error)
                m_grp_opts.on_error(nic, ec, context);
        }
    }

    template <typename Plan>
    detail::nic_group_errors build(const Plan &planned)
    {
        std::lock_guard lock(m_mutex);
        return m_seed.build(planned);
    }
};

}

#include "mdnspp/detail/dynamic_nic_group.h"

#endif

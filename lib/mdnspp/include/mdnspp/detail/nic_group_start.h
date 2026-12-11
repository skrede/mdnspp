#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_START_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_START_H

#include "mdnspp/detail/nic_group_slots.h"
#include "mdnspp/detail/nic_group_watches.h"

#include "mdnspp/policy.h"
#include "mdnspp/basic_observer.h"
#include "mdnspp/network_interface.h"
#include "mdnspp/nic_group_options.h"
#include "mdnspp/basic_service_server.h"
#include "mdnspp/basic_service_monitor.h"

#include <mutex>
#include <memory>
#include <cstdint>
#include <utility>
#include <functional>
#include <system_error>

namespace mdnspp::detail {

class member_fault_reporter
{
public:
    virtual void report(const network_interface &nic, const std::weak_ptr<bool> &slot, std::error_code ec) = 0;

protected:
    ~member_fault_reporter() = default;
};

// A member's done handler. Member completions are posted, so one can run after the group stopped or was destroyed, or
// after its slot was removed; both tokens are checked before the reporter is touched.
class member_fault
{
public:
    member_fault(member_fault_reporter &reporter, std::weak_ptr<bool> group, std::weak_ptr<bool> slot,
                 network_interface nic)
        : m_nic(std::move(nic))
        , m_slot(std::move(slot))
        , m_group(std::move(group))
        , m_reporter(reporter)
    {
    }

    void operator()(std::error_code ec) const
    {
        if(!ec || ec == std::errc::operation_canceled || m_group.expired() || m_slot.expired())
            return;
        m_reporter.get().report(m_nic, m_slot, ec);
    }

private:
    network_interface m_nic;
    std::weak_ptr<bool> m_slot;
    std::weak_ptr<bool> m_group;
    std::reference_wrapper<member_fault_reporter> m_reporter;
};

template <policy_like P, template <typename...> class... Peers>
class nic_group_faults final : public member_fault_reporter
{
public:
    using executor_type = typename P::executor_type;

    nic_group_faults(std::mutex &mutex, executor_type &ex, const std::shared_ptr<bool> &alive,
                     nic_group_slots<P, Peers...> &slots, basic_nic_group_options<P> &grp_opts)
        : m_mutex(mutex)
        , m_executor(ex)
        , m_alive(alive)
        , m_slots(slots)
        , m_grp_opts(grp_opts)
    {
    }

    member_fault handler_for(const network_interface &nic, std::weak_ptr<bool> slot)
    {
        return member_fault(*this, m_alive, std::move(slot), nic);
    }

    void report(const network_interface &nic, const std::weak_ptr<bool> &slot, std::error_code ec) override
    {
        P::post(m_executor, [this, group = std::weak_ptr<bool>(m_alive), slot, nic, ec]
        {
            if(group.expired() || !remove(nic.index, slot))
                return;
            if(m_grp_opts.on_error)
                m_grp_opts.on_error(nic, ec, "receive");
        });
    }

private:
    std::mutex &m_mutex;
    executor_type &m_executor;
    const std::shared_ptr<bool> &m_alive;
    nic_group_slots<P, Peers...> &m_slots;
    basic_nic_group_options<P> &m_grp_opts;

    bool remove(uint32_t index, const std::weak_ptr<bool> &slot)
    {
        std::lock_guard lock(m_mutex);
        if(slot.expired())
            return false;
        m_slots.remove(index);
        return true;
    }
};

template <policy_like P>
void start_peer(basic_service_monitor<P> &inst, const watch_names &watches, const member_fault &fault)
{
    for(const auto &svc_type : watches)
        inst.watch(svc_type.str());
    inst.async_start(fault);
}

template <policy_like P>
void start_peer(basic_service_server<P> &inst, const watch_names &, const member_fault &fault)
{
    inst.async_start({}, fault);
}

template <policy_like P>
void start_peer(basic_observer<P> &inst, const watch_names &, const member_fault &fault)
{
    inst.async_observe(fault);
}

}

#endif

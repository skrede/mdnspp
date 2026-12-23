#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_FAMILY_UNION_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_FAMILY_UNION_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/instance_diff.h"
#include "mdnspp/detail/nic_group_family.h"
#include "mdnspp/detail/nic_group_collect.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"

#include <array>
#include <memory>
#include <string>
#include <vector>
#include <utility>
#include <optional>
#include <unordered_map>

namespace mdnspp::detail {

// Runs on the group's executor one handler at a time (the single-threaded run() contract). A user callback may re-enter
// or destroy the union, so each change is complete before a callback runs and the union is not touched once it is gone.
class nic_family_union
{
    using family_views = std::array<std::optional<resolved_service>, address_families.size()>;

public:
    using found_callback = move_only_function<void(const resolved_service &)>;
    using updated_callback = move_only_function<void(const resolved_service &, update_event, dns_type)>;
    using lost_callback = move_only_function<void(const resolved_service &, loss_reason)>;
    using state_reader = move_only_function<std::optional<resolved_service>(const dns_name &)>;

    nic_family_union(found_callback on_found, updated_callback on_updated, lost_callback on_lost)
        : m_lost_cb(std::move(on_lost))
        , m_found_cb(std::move(on_found))
        , m_updated_cb(std::move(on_updated))
        , m_alive(std::make_shared<bool>(true))
        , m_services()
        , m_reader_cbs()
    {
    }

    nic_family_union(const nic_family_union &) = delete;
    nic_family_union &operator=(const nic_family_union &) = delete;
    nic_family_union(nic_family_union &&) = delete;
    nic_family_union &operator=(nic_family_union &&) = delete;

    ~nic_family_union()
    {
        *m_alive = false;
    }

    void attach(address_family family, state_reader reader)
    {
        m_reader_cbs[family_slot(family)] = std::move(reader);
    }

    // The peers of a stopped group outlive the callback that stopped it; their remaining events go nowhere.
    void close()
    {
        *m_alive = false;
    }

    void found(address_family family, const resolved_service &svc)
    {
        store(family, svc);
    }

    void updated(address_family family, const resolved_service &svc, update_event, dns_type)
    {
        store(family, svc);
    }

    void lost(address_family family, const resolved_service &svc, loss_reason reason)
    {
        if(!*m_alive)
            return;
        auto it = m_services.find(svc.instance_name.comparison_key());
        if(it == m_services.end())
            return;
        const std::optional<resolved_service> before = united(it->second);
        it->second[family_slot(family)].reset();
        const std::optional<resolved_service> after = united(it->second);
        if(after)
            return forward(before, *after);
        m_services.erase(it);
        if(before)
            m_lost_cb(*before, reason);
    }

private:
    lost_callback m_lost_cb;
    found_callback m_found_cb;
    updated_callback m_updated_cb;
    std::shared_ptr<bool> m_alive;
    std::unordered_map<std::string, family_views> m_services;
    std::array<state_reader, address_families.size()> m_reader_cbs;

    // A family whose monitor no longer lists the instance (its SRV is gone) keeps its last view and forwards nothing.
    void store(address_family family, const resolved_service &svc)
    {
        if(!*m_alive)
            return;
        std::optional<resolved_service> view = family_state(family, svc);
        if(!view)
            return;
        family_views &views = m_services[svc.instance_name.comparison_key()];
        const std::optional<resolved_service> before = united(views);
        views[family_slot(family)] = std::move(view);
        if(const std::optional<resolved_service> after = united(views))
            forward(before, *after);
    }

    std::optional<resolved_service> family_state(address_family family, const resolved_service &svc)
    {
        state_reader &reader = m_reader_cbs[family_slot(family)];
        return reader ? reader(svc.instance_name) : std::optional<resolved_service>{svc};
    }

    void forward(const std::optional<resolved_service> &before, const resolved_service &after)
    {
        if(!before)
            return m_found_cb(after);
        const std::shared_ptr<bool> alive = m_alive;
        for(const instance_change &change : diff_instance(*before, after))
        {
            if(!*alive)
                return;
            m_updated_cb(change.event == update_event::removed ? *before : after, change.event, change.type);
        }
    }

    static std::optional<resolved_service> united(const family_views &views)
    {
        std::optional<resolved_service> result;
        for(const auto &view : views)
        {
            if(!view)
                continue;
            if(result)
                merge_into(*result, *view);
            else
                result = *view;
        }
        return result;
    }
};

using nic_family_unions = std::vector<std::unique_ptr<nic_family_union>>;

}

#endif

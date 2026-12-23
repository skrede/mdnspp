#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_FAMILY_ROUTING_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_FAMILY_ROUTING_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/nic_family_union.h"
#include "mdnspp/detail/nic_group_family.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"
#include "mdnspp/network_interface.h"

#include <memory>
#include <string>
#include <vector>
#include <cstddef>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

template <typename GroupOptions>
std::unique_ptr<nic_family_union> make_stamped_union(GroupOptions &grp, const network_interface &nic)
{
    return std::make_unique<nic_family_union>(
        [&grp, nic](const resolved_service &svc)
        {
            if(grp.on_found)
                grp.on_found(nic, svc);
        },
        [&grp, nic](const resolved_service &svc, update_event event, dns_type type)
        {
            if(grp.on_updated)
                grp.on_updated(nic, svc, event, type);
        },
        [&grp, nic](const resolved_service &svc, loss_reason reason)
        {
            if(grp.on_lost)
                grp.on_lost(nic, svc, reason);
        });
}

template <typename GroupOptions>
nic_family_union &union_for(nic_family_unions &unions, std::size_t element, GroupOptions &grp,
                            const network_interface &nic)
{
    if(unions.size() <= element)
        unions.resize(element + 1);
    if(!unions[element])
        unions[element] = make_stamped_union(grp, nic);
    return *unions[element];
}

inline std::optional<resolved_service> state_of(const std::vector<resolved_service> &services, const dns_name &name)
{
    const std::string key = name.comparison_key();
    auto it = std::ranges::find_if(services, [&key](const resolved_service &svc)
    {
        return svc.instance_name.comparison_key() == key;
    });
    return it == services.end() ? std::nullopt : std::optional<resolved_service>{*it};
}

template <typename Monitor>
nic_family_union::state_reader monitor_state_reader(Monitor &monitor)
{
    return [&monitor](const dns_name &name)
    {
        return state_of(monitor.services(), name);
    };
}

inline void route_monitor_events(monitor_options &opts, nic_family_union &fan_in, address_family family)
{
    opts.on_found = [&fan_in, family](const resolved_service &svc)
    {
        fan_in.found(family, svc);
    };
    opts.on_updated = [&fan_in, family](const resolved_service &svc, update_event event, dns_type type)
    {
        fan_in.updated(family, svc, event, type);
    };
    opts.on_lost = [&fan_in, family](const resolved_service &svc, loss_reason reason)
    {
        fan_in.lost(family, svc, reason);
    };
}

}

#endif

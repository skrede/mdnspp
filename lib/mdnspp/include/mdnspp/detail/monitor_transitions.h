#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_TRANSITIONS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_TRANSITIONS_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/monitor_events.h"
#include "mdnspp/detail/monitor_published.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/monitor_options.h"

#include <vector>

namespace mdnspp::detail {

inline bool has_address(const resolved_service &service)
{
    return !service.ipv4_addresses.empty() || !service.ipv6_addresses.empty();
}

inline bool complete(const derived_instance &derived)
{
    return derived.service && has_address(*derived.service);
}

inline void publish_if_resolved(monitor_published &published, const dns_name &instance, const dns_name &type,
                                const derived_instance &derived, std::vector<monitor_event> &events)
{
    if(!complete(derived))
        return;
    published.publish(instance, published_instance{type, *derived.service, true, derived.service->hostname});
    queue_found(events, *derived.service);
}

inline void queue_removals(std::vector<monitor_event> &events, const resolved_service &before,
                           const resolved_service &after)
{
    for(const auto &change : diff_instance(before, after))
    {
        if(change.event == update_event::removed)
            queue_updated(events, before, change.event, change.type);
    }
}

inline void hide_instance(monitor_published &published, const dns_name &instance, const derived_instance &derived,
                          std::vector<monitor_event> &events)
{
    const auto *entry = published.find(instance);
    if(entry->visible && !derived.service)
        queue_updated(events, entry->last_known, update_event::removed, dns_type::srv);
    else if(entry->visible)
        queue_removals(events, entry->last_known, *derived.service);
    published.hide(instance, derived.service ? derived.service->hostname : dns_name{});
}

inline void update_published(monitor_published &published, const dns_name &instance,
                             const derived_instance &derived, std::vector<monitor_event> &events)
{
    const auto *entry = published.find(instance);
    if(!complete(derived))
        hide_instance(published, instance, derived, events);
    else
    {
        if(entry->visible)
            queue_diff(events, entry->last_known, *derived.service);
        else
            queue_updated(events, *derived.service, update_event::added, dns_type::srv);
        published.show(instance, *derived.service);
    }
}

}

#endif

#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_TRANSITIONS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_TRANSITIONS_H

#include "mdnspp/detail/service_view.h"
#include "mdnspp/detail/instance_diff.h"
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

inline void queue_changes(std::vector<monitor_event> &events, const resolved_service &before,
                          const resolved_service &after, update_event kind)
{
    for(const auto &change : diff_instance(before, after))
    {
        if(change.event == kind)
            queue_updated(events, kind == update_event::removed ? before : after, change.event, change.type);
    }
}

inline resolved_service bare_instance(const dns_name &instance)
{
    resolved_service bare;
    bare.instance_name = instance;
    return bare;
}

inline void hide_instance(monitor_published &published, const dns_name &instance, const derived_instance &derived,
                          std::vector<monitor_event> &events)
{
    const auto *entry = published.find(instance);
    if(entry->visible)
        queue_changes(events, entry->last_known, bare_instance(instance), update_event::removed);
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
            queue_changes(events, bare_instance(instance), *derived.service, update_event::added);
        published.show(instance, *derived.service);
    }
}

}

#endif

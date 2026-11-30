#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_EVENTS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_EVENTS_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/instance_diff.h"

#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"

#include <vector>
#include <utility>

namespace mdnspp::detail {

enum class monitor_event_kind
{
    found,
    updated,
    lost,
};

struct monitor_event
{
    monitor_event_kind kind;
    resolved_service service;
    update_event update{};
    dns_type type{};
    loss_reason reason{};
};

inline void queue_found(std::vector<monitor_event> &events, resolved_service service)
{
    events.push_back({monitor_event_kind::found, std::move(service)});
}

inline void queue_updated(std::vector<monitor_event> &events, resolved_service service, update_event update,
                          dns_type type)
{
    events.push_back({monitor_event_kind::updated, std::move(service), update, type});
}

inline void queue_lost(std::vector<monitor_event> &events, resolved_service service, loss_reason reason)
{
    events.push_back({monitor_event_kind::lost, std::move(service), update_event{}, dns_type{}, reason});
}

// A removed SRV reports the superseded state; every other change reports the state that now holds.
inline void queue_diff(std::vector<monitor_event> &events, const resolved_service &before,
                       const resolved_service &after)
{
    for(const auto &change : diff_instance(before, after))
    {
        bool superseded = change.event == update_event::removed && change.type == dns_type::srv;
        queue_updated(events, superseded ? before : after, change.event, change.type);
    }
}

inline void fire_event(monitor_event &event, monitor_options &opts)
{
    switch(event.kind)
    {
    case monitor_event_kind::found:
        if(opts.on_found)
            opts.on_found(event.service);
        break;
    case monitor_event_kind::updated:
        if(opts.on_updated)
            opts.on_updated(event.service, event.update, event.type);
        break;
    case monitor_event_kind::lost:
        if(opts.on_lost)
            opts.on_lost(event.service, event.reason);
        break;
    }
}

inline void fire_events(std::vector<monitor_event> events, monitor_options &opts)
{
    for(auto &event : events)
        fire_event(event, opts);
}

}

#endif

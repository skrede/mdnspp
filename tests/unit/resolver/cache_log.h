#ifndef HPP_GUARD_MDNSPP_RESOLVER_CACHE_LOG_H
#define HPP_GUARD_MDNSPP_RESOLVER_CACHE_LOG_H

#include "monitor/fixture.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/cache_options.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"

#include <vector>
#include <cstddef>

namespace {

struct event_log
{
    std::vector<mdnspp::dns_name> found;
    std::vector<mdnspp::resolved_service> services;
    std::size_t lost;
    std::size_t updated;
    std::size_t evicted;

    event_log()
        : found()
        , services()
        , lost(0)
        , updated(0)
        , evicted(0)
    {
    }
};

inline mdnspp::monitor_options recording(event_log &log)
{
    mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [&log](const mdnspp::resolved_service &svc)
    {
        log.found.push_back(svc.instance_name);
        log.services.push_back(svc);
    };
    opts.on_lost = [&log](const mdnspp::resolved_service &, mdnspp::loss_reason) { ++log.lost; };
    opts.on_updated = [&log](const mdnspp::resolved_service &, mdnspp::update_event, mdnspp::dns_type)
    { ++log.updated; };
    return opts;
}

inline mdnspp::cache_options counting_eviction(event_log &log)
{
    return mdnspp::cache_options{
        .on_evicted = [&log](std::vector<mdnspp::cache_entry> gone) { log.evicted += gone.size(); },
        .max_entries = 64,
        .max_entries_per_origin = 32,
    };
}

}

#endif

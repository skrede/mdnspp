#ifndef HPP_GUARD_MDNSPP_RESOLVER_PARITY_H
#define HPP_GUARD_MDNSPP_RESOLVER_PARITY_H

#include "monitor/fixture.h"

#include "support/response_packets.h"

#include "mdnspp/records.h"
#include "mdnspp/resolved_service.h"

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <algorithm>

namespace parity {

using records = std::vector<mdnspp::mdns_record_variant>;

inline constexpr const char *type = "_http._tcp.local";

enum class shape
{
    one_packet,
    per_record
};

struct run_result
{
    std::vector<mdnspp::resolved_service> services;
    std::vector<std::string> log;
};

inline std::string describe(const mdnspp::resolved_service &svc)
{
    std::string text = svc.instance_name.comparison_key() + " " + svc.hostname.comparison_key() + ":" +
                       std::to_string(svc.port) + " p" + std::to_string(svc.priority) + " w" +
                       std::to_string(svc.weight);
    for(const std::string &address : svc.ipv4_addresses)
        text += " " + address;
    for(const std::string &address : svc.ipv6_addresses)
        text += " " + address;
    for(const mdnspp::service_txt &entry : svc.txt_entries)
        text += " " + entry.key + "=" + entry.value.value_or("");
    return text;
}

inline mdnspp::monitor_options logging_options(std::vector<std::string> &log)
{
    mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [&log](const mdnspp::resolved_service &svc) { log.push_back("found " + describe(svc)); };
    opts.on_lost = [&log](const mdnspp::resolved_service &svc, mdnspp::loss_reason)
    {
        log.push_back("lost " + svc.instance_name.comparison_key());
    };
    opts.on_updated = [&log](const mdnspp::resolved_service &svc, mdnspp::update_event ev, mdnspp::dns_type kind)
    {
        std::string verb = ev == mdnspp::update_event::added ? "added " : "removed ";
        log.push_back(verb + std::to_string(static_cast<uint16_t>(kind)) + " " + describe(svc));
    };
    return opts;
}

inline void deliver(monitor_fixture &f, const records &order, shape how)
{
    if(how == shape::one_packet)
        f.inject(mdnspp::test_support::response_packet(order));
    else
    {
        for(auto &packet : mdnspp::test_support::one_packet_per_record(order))
            f.inject(std::move(packet));
    }
}

inline run_result run_monitor(const records &order, shape how, std::chrono::milliseconds settle = {})
{
    run_result result;
    monitor_fixture f{logging_options(result.log), no_refresh_options()};
    f.watch_and_start({type});
    deliver(f, order, how);
    if(settle.count() > 0)
        f.run_scheduler_for(settle);
    result.services = f.mon.services();
    return result;
}

inline std::vector<mdnspp::resolved_service> complete_subset(std::vector<mdnspp::resolved_service> services)
{
    std::erase_if(services, [](const mdnspp::resolved_service &svc) {
        return svc.hostname.empty() || (svc.ipv4_addresses.empty() && svc.ipv6_addresses.empty());
    });
    return services;
}

inline bool same_parity(const std::vector<mdnspp::resolved_service> &lhs,
                        const std::vector<mdnspp::resolved_service> &rhs)
{
    return std::ranges::equal(lhs, rhs, [](const mdnspp::resolved_service &a, const mdnspp::resolved_service &b) {
        return a.instance_name == b.instance_name && a.hostname == b.hostname && a.port == b.port &&
               a.txt_entries == b.txt_entries && a.ipv4_addresses == b.ipv4_addresses &&
               a.ipv6_addresses == b.ipv6_addresses && a.wire_ttl == b.wire_ttl && a.priority == b.priority &&
               a.weight == b.weight;
    });
}

inline std::string order_text(const records &order)
{
    std::string text;
    for(const mdnspp::mdns_record_variant &rec : order)
        text += std::string{mdnspp::to_string(mdnspp::record_type(rec))} + " ";
    return text;
}

}

#endif

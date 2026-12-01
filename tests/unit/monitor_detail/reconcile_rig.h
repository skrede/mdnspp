#ifndef HPP_GUARD_MDNSPP_MONITOR_DETAIL_RECONCILE_RIG_H
#define HPP_GUARD_MDNSPP_MONITOR_DETAIL_RECONCILE_RIG_H

#include "cache/helpers.h"

#include "mdnspp/mdns_options.h"
#include "mdnspp/monitor_options.h"

#include "mdnspp/detail/host_addresses.h"
#include "mdnspp/detail/monitor_touched.h"
#include "mdnspp/detail/monitor_interest.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/monitor_reconfirm.h"
#include "mdnspp/detail/monitor_follow_ups.h"
#include "mdnspp/detail/monitor_reconciler.h"

#include <array>
#include <cctype>
#include <memory>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

namespace {

using mdnspp::testing::scoped_test_clock;

inline std::string dns_label(dns_type type)
{
    std::string label(mdnspp::to_string(type));
    std::ranges::transform(label, label.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return label;
}

inline std::string loss_label(loss_reason reason)
{
    constexpr std::array<const char *, 3> names{"timeout", "goodbye", "unwatched"};
    return names[static_cast<std::size_t>(reason)];
}

inline endpoint sender(const std::string &address = "192.0.2.1")
{
    return endpoint{.address = address, .port = 5353};
}

struct reconcile_rig
{
    scoped_test_clock clock_scope;
    std::vector<std::string> log;
    std::vector<std::string> refreshes;
    std::vector<std::string> forgets;
    std::vector<resolved_service> payloads;
    std::vector<std::size_t> visible_at_event;
    monitor_options opts;
    monitor_options observing;
    record_cache<clock_type> cache;
    mdnspp::detail::monitor_schedule<clock_type> schedule;
    mdnspp::mdns_options mdns_opts;
    std::vector<std::vector<std::vector<std::byte>>> queries;
    mdnspp::detail::monitor_interest interest;
    std::shared_ptr<bool> alive;
    mdnspp::detail::monitor_reconfirm<clock_type> reconfirm;
    mdnspp::detail::monitor_follow_ups<clock_type> follow_ups;
    mdnspp::detail::monitor_reconciler<clock_type> rec;

    reconcile_rig()
        : clock_scope()
        , log()
        , refreshes()
        , forgets()
        , payloads()
        , visible_at_event()
        , opts(make_options())
        , observing(observe_options())
        , cache()
        , schedule()
        , mdns_opts()
        , queries()
        , interest()
        , alive(std::make_shared<bool>(true))
        , reconfirm(cache, opts, mdns_opts,
                    [this](std::vector<std::vector<std::byte>> packets) { queries.push_back(std::move(packets)); },
                    [this](const dns_name &instance) { rec.lose_unconfirmed(instance); })
        , follow_ups(cache, observing, mdns_opts, alive, [](std::vector<std::vector<std::byte>>) {}, [] {},
                     [](const dns_name &) {})
        , rec(cache, schedule, opts, interest, reconfirm, follow_ups, alive,
              [this](const dns_name &name, uint32_t ttl) { note_refresh(name, ttl); },
              [this](const dns_name &name) { forgets.push_back(name.str()); })
    {
    }

    void watch(const dns_name &type) { schedule.add_watch(type, [] { return std::chrono::milliseconds{0}; }); }

    void receive(const std::vector<mdns_record_variant> &records, const endpoint &from = sender())
    {
        auto before = mdnspp::detail::snapshot_hosts(records, rec.lookup());
        for(const auto &record : records)
            cache.insert(record, from);
        mdnspp::detail::touched_instances touched;
        for(const auto &record : records)
            mdnspp::detail::touch_inserted(touched, record);
        mdnspp::detail::touch_changed_hosts(touched, before, rec.lookup());
        rec.reconcile(touched);
    }

    void sweep() { rec.expire(cache.erase_expired()); }

    void advance_and_sweep(std::chrono::seconds by)
    {
        clock_type::advance(by);
        sweep();
    }

private:
    void note_refresh(const dns_name &name, uint32_t ttl)
    {
        refreshes.push_back(name.str() + " " + std::to_string(ttl));
    }

    void record(std::string line, const resolved_service &service)
    {
        log.push_back(std::move(line));
        payloads.push_back(service);
        visible_at_event.push_back(rec.services().size());
    }

    static monitor_options observe_options()
    {
        monitor_options options;
        options.mode = monitor_mode::observe;
        return options;
    }

    monitor_options make_options()
    {
        monitor_options options;
        options.on_found = [this](const resolved_service &svc) { record("found " + svc.instance_name.str(), svc); };
        options.on_updated = [this](const resolved_service &svc, update_event event, dns_type type) {
            std::string verb = event == update_event::added ? "added " : "removed ";
            record("updated " + verb + dns_label(type), svc);
        };
        options.on_lost = [this](const resolved_service &svc, loss_reason reason) {
            record("lost " + loss_label(reason) + " " + svc.instance_name.str(), svc);
        };
        return options;
    }
};

inline const std::string service_type{"_http._tcp.local."};
inline const std::string instance_name{"Svc._http._tcp.local."};

inline std::vector<mdns_record_variant> full_instance(uint16_t port = 8080)
{
    return {make_ptr_record(service_type, instance_name), make_srv(instance_name, "host.local.", port),
            make_a_record("host.local.", "192.0.2.10")};
}

}

#endif

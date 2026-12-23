#ifndef HPP_GUARD_MDNSPP_MONITOR_DETAIL_RECONCILE_RIG_H
#define HPP_GUARD_MDNSPP_MONITOR_DETAIL_RECONCILE_RIG_H

#include "cache/helpers.h"

#include "mdnspp/mdns_options.h"
#include "mdnspp/monitor_options.h"

#include "mdnspp/detail/monitor_interest.h"
#include "mdnspp/detail/monitor_receiver.h"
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

inline std::string dns_label(mdnspp::dns_type type)
{
    std::string label(mdnspp::to_string(type));
    std::ranges::transform(label, label.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return label;
}

inline std::string loss_label(mdnspp::loss_reason reason)
{
    constexpr std::array<const char *, 3> names{"timeout", "goodbye", "unwatched"};
    return names[static_cast<std::size_t>(reason)];
}

inline mdnspp::endpoint sender(const std::string &address = "192.0.2.1")
{
    return mdnspp::endpoint{.address = address, .port = 5353};
}

struct reconcile_rig
{
    mdnspp::testing::scoped_test_clock clock_scope;
    std::vector<std::string> log;
    std::vector<std::string> refreshes;
    std::vector<std::string> forgets;
    std::vector<std::string> ptr_refreshes;
    std::vector<std::string> ptr_forgets;
    std::vector<mdnspp::resolved_service> payloads;
    std::vector<std::size_t> visible_at_event;
    mdnspp::monitor_options opts;
    mdnspp::monitor_options observing;
    mdnspp::record_cache<clock_type> cache;
    mdnspp::detail::monitor_schedule<clock_type> schedule;
    mdnspp::mdns_options mdns_opts;
    std::vector<std::vector<std::vector<std::byte>>> queries;
    mdnspp::detail::monitor_interest interest;
    std::shared_ptr<bool> alive;
    mdnspp::detail::monitor_reconfirm<clock_type> reconfirm;
    mdnspp::detail::monitor_follow_ups<clock_type> follow_ups;
    mdnspp::detail::monitor_reconciler<clock_type> rec;
    mdnspp::detail::monitor_receiver<clock_type> receiver;

    reconcile_rig()
        : clock_scope()
        , log()
        , refreshes()
        , forgets()
        , ptr_refreshes()
        , ptr_forgets()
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
        , reconfirm(cache, schedule.ptr_refresh(), opts, mdns_opts,
                    [this](std::vector<std::vector<std::byte>> packets) { queries.push_back(std::move(packets)); },
                    [this](const mdnspp::dns_name &instance) { rec.lose_unconfirmed(instance); })
        , follow_ups(cache, observing, mdns_opts, alive, [](std::vector<std::vector<std::byte>>) {}, [] {},
                     [](const mdnspp::dns_name &) {})
        , rec(cache, schedule, opts, interest, reconfirm, follow_ups, alive,
              [this](const mdnspp::dns_name &name, std::optional<uint32_t> ttl) { note_refresh(name, ttl); },
              [this](const mdnspp::dns_name &name) { forgets.push_back(name.str()); },
              [this](const mdnspp::dns_name &type, const mdnspp::dns_name &name, std::optional<uint32_t> ttl)
              {
                  if(ttl)
                      ptr_refreshes.push_back(type.str() + " " + name.str() + " " + std::to_string(*ttl));
              },
              [this](const mdnspp::dns_name &name) { ptr_forgets.push_back(name.str()); })
        , receiver(cache, rec, alive)
    {
    }

    void watch(const mdnspp::dns_name &type) { schedule.add_watch(type, [] { return std::chrono::milliseconds{0}; }); }

    void receive(const std::vector<mdnspp::mdns_record_variant> &records, const mdnspp::endpoint &from = sender())
    {
        receiver.handle_records(from, records);
    }

    void sweep() { rec.expire(cache.erase_expired()); }

    void advance_and_sweep(std::chrono::seconds by)
    {
        clock_type::advance(by);
        sweep();
    }

private:
    void note_refresh(const mdnspp::dns_name &name, std::optional<uint32_t> ttl)
    {
        if(ttl)
            refreshes.push_back(name.str() + " " + std::to_string(*ttl));
    }

    void record(std::string line, const mdnspp::resolved_service &service)
    {
        log.push_back(std::move(line));
        payloads.push_back(service);
        visible_at_event.push_back(rec.services().size());
    }

    static mdnspp::monitor_options observe_options()
    {
        mdnspp::monitor_options options;
        options.mode = mdnspp::monitor_mode::observe;
        return options;
    }

    mdnspp::monitor_options make_options()
    {
        mdnspp::monitor_options options;
        options.on_found = [this](const mdnspp::resolved_service &svc)
        { record("found " + svc.instance_name.str(), svc); };
        options.on_updated =
            [this](const mdnspp::resolved_service &svc, mdnspp::update_event event, mdnspp::dns_type type)
        {
            std::string verb = event == mdnspp::update_event::added ? "added " : "removed ";
            record("updated " + verb + dns_label(type), svc);
        };
        options.on_lost = [this](const mdnspp::resolved_service &svc, mdnspp::loss_reason reason) {
            record("lost " + loss_label(reason) + " " + svc.instance_name.str(), svc);
        };
        return options;
    }
};

inline const std::string service_type{"_http._tcp.local."};
inline const std::string instance_name{"Svc._http._tcp.local."};

inline std::vector<mdnspp::mdns_record_variant> full_instance(uint16_t port = 8080)
{
    return {make_ptr_record(service_type, instance_name), make_srv(instance_name, "host.local.", port),
            make_a_record("host.local.", "192.0.2.10")};
}

}

#endif

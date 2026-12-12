#ifndef HPP_GUARD_MDNSPP_MONITOR_DESTROY_HELPERS_H
#define HPP_GUARD_MDNSPP_MONITOR_DESTROY_HELPERS_H

#include "fixture.h"

#include "support/response_packets.h"

#include "mdnspp/testing/test_clock.h"

#include <chrono>
#include <memory>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <algorithm>
#include <string_view>

namespace {

using std::chrono::milliseconds;
using std::chrono::seconds;

enum class destroy_on
{
    never,
    found,
    updated,
    lost,
};

struct destroyable_monitor
{
    destroyable_monitor()
        : clock_scope{}
        , ex{}
        , mon{}
    {
    }

    void create(mdnspp::monitor_options opts, mdnspp::mdns_options mdns_opts = {}, mdnspp::cache_options copts = {})
    {
        mon = std::make_unique<test_monitor>(ex, std::move(opts), mdnspp::socket_options{}, std::move(mdns_opts),
                                             std::move(copts));
    }

    void start()
    {
        mon->async_start();
        ex.drain_posted();
    }

    void watch(std::string_view type)
    {
        mon->watch(type);
        ex.drain_posted();
    }

    void unwatch(std::string_view type)
    {
        mon->unwatch(type);
        ex.drain_posted();
    }

    void inject(std::vector<std::byte> packet, const mdnspp::endpoint &from = default_sender())
    {
        mon->socket().inject_receive(from, std::move(packet));
        ex.drain_posted();
    }

    void tick_after(milliseconds delay)
    {
        test_clock::advance(delay);
        mon->scheduler_timer_for_test().fire();
        ex.drain_posted();
    }

    void tick_for(seconds total)
    {
        auto end = test_clock::now() + total;
        for(std::size_t step = 0; mon && step < 10000 && test_clock::now() < end; ++step)
            tick_after(std::max(mon->scheduler_timer_for_test().last_duration(), milliseconds{1}));
    }

    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    std::unique_ptr<test_monitor> mon;
};

inline mdnspp::monitor_options destroying_options(destroyable_monitor &owner, std::vector<std::string> &log,
                                                  destroy_on trigger, mdnspp::monitor_mode mode)
{
    auto note = [&owner, &log, trigger](std::string line, destroy_on kind)
    {
        log.push_back(std::move(line));
        if(trigger == kind)
            owner.mon.reset();
    };
    mdnspp::monitor_options opts = mode_options(mode);
    opts.on_found = [note](const mdnspp::resolved_service &svc)
    {
        note("found " + svc.instance_name.str(), destroy_on::found);
    };
    opts.on_updated = [note](const mdnspp::resolved_service &svc, mdnspp::update_event event, mdnspp::dns_type)
    {
        note(std::string{event == mdnspp::update_event::added ? "added " : "removed "} + svc.instance_name.str(),
             destroy_on::updated);
    };
    opts.on_lost = [note](const mdnspp::resolved_service &svc, mdnspp::loss_reason)
    {
        note("lost " + svc.instance_name.str(), destroy_on::lost);
    };
    return opts;
}

inline std::vector<std::byte> two_instances(uint32_t ptr_ttl, uint32_t srv_ttl)
{
    const char *const type = "_http._tcp.local";
    return mdnspp::test_support::response_packet(
        {mdnspp::test_support::ptr_record(type, "Alpha._http._tcp.local", ptr_ttl),
         mdnspp::test_support::srv_record("Alpha._http._tcp.local", "alpha.local", 8080, srv_ttl),
         mdnspp::test_support::a_record("alpha.local", "192.0.2.10", 4500),
         mdnspp::test_support::ptr_record(type, "Beta._http._tcp.local", ptr_ttl),
         mdnspp::test_support::srv_record("Beta._http._tcp.local", "beta.local", 8080, srv_ttl),
         mdnspp::test_support::a_record("beta.local", "192.0.2.11", 4500)});
}

}

#endif

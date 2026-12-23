#include "fixture.h"

#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <ranges>
#include <vector>
#include <cstddef>
#include <utility>
#include <optional>
#include <algorithm>
#include <functional>

namespace {

using std::chrono::seconds;
using namespace mdnspp::test_support;

constexpr const char *type = "_http._tcp.local";
constexpr const char *instance = "Rec._http._tcp.local";
constexpr const char *host = "rec.local";

struct event_log
{
    int32_t found;
    std::vector<mdnspp::update_event> events;
    std::vector<mdnspp::dns_type> rtypes;
    std::vector<mdnspp::resolved_service> payloads;
    std::vector<mdnspp::loss_reason> losses;
    std::vector<std::size_t> visible_at_found;
    std::vector<std::size_t> visible_at_loss;
    std::optional<std::reference_wrapper<test_monitor>> mon;

    event_log()
        : found(0)
        , events()
        , rtypes()
        , payloads()
        , losses()
        , visible_at_found()
        , visible_at_loss()
        , mon()
    {
    }

    std::size_t visible() const { return mon ? mon->get().services().size() : 0; }
};

mdnspp::monitor_options observe_options(event_log &log)
{
    mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [&log](const mdnspp::resolved_service &)
    {
        ++log.found;
        log.visible_at_found.push_back(log.visible());
    };
    opts.on_updated = [&log](const mdnspp::resolved_service &svc, mdnspp::update_event ev, mdnspp::dns_type rtype)
    {
        log.events.push_back(ev);
        log.rtypes.push_back(rtype);
        log.payloads.push_back(svc);
    };
    opts.on_lost = [&log](const mdnspp::resolved_service &, mdnspp::loss_reason reason)
    {
        log.losses.push_back(reason);
        log.visible_at_loss.push_back(log.visible());
    };
    return opts;
}

std::vector<std::byte> established(uint32_t ptr_ttl, uint32_t srv_ttl)
{
    return response_packet({ptr_record(type, instance, ptr_ttl), srv_record(instance, host, 8080, srv_ttl),
                            txt_record(instance, {{"k", "v"}}, 4500), a_record(host, "10.0.0.1", 4500)});
}

}

TEST_CASE("a PTR goodbye loses the instance with reason goodbye once the grace has passed", "[monitor][reconcile]")
{
    event_log log;
    monitor_fixture f{observe_options(log), no_refresh_options()};
    f.watch_and_start({type});
    f.inject(established(4500, 4500));

    f.inject(response_packet({ptr_record(type, instance, 0)}));
    f.run_scheduler_for(seconds{2});

    CHECK(log.losses == std::vector<mdnspp::loss_reason>{mdnspp::loss_reason::goodbye});
}

TEST_CASE("a PTR that expires before its SRV loses the instance with reason timeout", "[monitor][reconcile]")
{
    event_log log;
    monitor_fixture f{observe_options(log), no_refresh_options()};
    f.watch_and_start({type});
    f.inject(established(2, 4500));

    f.run_scheduler_for(seconds{3});

    CHECK(log.losses == std::vector<mdnspp::loss_reason>{mdnspp::loss_reason::timeout});
}

TEST_CASE("an SRV that expires while its PTR stays is reported removed, not lost", "[monitor][reconcile]")
{
    event_log log;
    monitor_fixture f{observe_options(log), no_refresh_options()};
    f.watch_and_start({type});
    f.inject(established(4500, 2));

    f.run_scheduler_for(seconds{3});

    CHECK(log.losses.empty());
    REQUIRE(log.events.size() == 3);
    CHECK(log.events == std::vector<mdnspp::update_event>(3, mdnspp::update_event::removed));
    CHECK(log.rtypes == std::vector<mdnspp::dns_type>{mdnspp::dns_type::srv, mdnspp::dns_type::txt,
                                                      mdnspp::dns_type::a});
    for(const auto &payload : log.payloads)
    {
        CHECK(payload.port == 8080);
        CHECK(payload.ipv4_addresses == std::vector<std::string>{"10.0.0.1"});
    }
    CHECK(f.mon.services().empty());
}

TEST_CASE("a returning SRV is reported added and the instance reappears", "[monitor][reconcile]")
{
    event_log log;
    monitor_fixture f{observe_options(log), no_refresh_options()};
    f.watch_and_start({type});
    f.inject(established(4500, 2));
    f.run_scheduler_for(seconds{3});

    f.inject(response_packet({srv_record(instance, host, 8080, 4500)}));

    CHECK(log.found == 1);
    REQUIRE(log.events.size() == 6);
    CHECK(std::ranges::all_of(log.events | std::views::drop(3),
                              [](mdnspp::update_event event) { return event == mdnspp::update_event::added; }));
    CHECK(std::vector<mdnspp::dns_type>(log.rtypes.begin() + 3, log.rtypes.end()) ==
          std::vector<mdnspp::dns_type>{mdnspp::dns_type::srv, mdnspp::dns_type::txt, mdnspp::dns_type::a});
    CHECK(f.mon.services().size() == 1);
}

TEST_CASE("services() inside on_found already holds the instance", "[monitor][reconcile]")
{
    event_log log;
    monitor_fixture f{observe_options(log), no_refresh_options()};
    log.mon = std::ref(f.mon);
    f.watch_and_start({type});

    f.inject(established(4500, 4500));

    CHECK(log.visible_at_found == std::vector<std::size_t>{1});
}

TEST_CASE("services() inside on_lost for an unwatch no longer holds the instance", "[monitor][reconcile]")
{
    event_log log;
    monitor_fixture f{observe_options(log), no_refresh_options()};
    log.mon = std::ref(f.mon);
    f.watch_and_start({type});
    f.inject(established(4500, 4500));

    f.mon.unwatch(type);
    f.ex.drain_posted();

    CHECK(log.losses == std::vector<mdnspp::loss_reason>{mdnspp::loss_reason::unwatched});
    CHECK(log.visible_at_loss == std::vector<std::size_t>{0});
}

TEST_CASE("unwatch forgets the refresh schedule of an instance that never resolved", "[monitor][reconcile]")
{
    monitor_fixture f{mode_options(mdnspp::monitor_mode::ttl_refresh)};
    f.watch_and_start({type});
    f.inject(response_packet({ptr_record(type, instance, 4500), srv_record(instance, host, 8080, 4500)}));
    REQUIRE(f.mon.refresh_schedule_count_for_test() == 1);

    f.mon.unwatch(type);
    f.ex.drain_posted();

    CHECK(f.mon.refresh_schedule_count_for_test() == 0);
}

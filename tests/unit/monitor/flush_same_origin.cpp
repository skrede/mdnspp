#include "fixture.h"

#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstdint>

namespace {

using std::chrono::seconds;
using namespace mdnspp::test_support;

struct change_log
{
    std::vector<std::string> events;
    int32_t losses;

    change_log()
        : events()
        , losses(0)
    {
    }
};

std::string describe(const mdnspp::resolved_service &svc, mdnspp::update_event ev, mdnspp::dns_type rtype)
{
    std::string text = ev == mdnspp::update_event::added ? "added " : "removed ";
    if(rtype == mdnspp::dns_type::srv)
        return text + "srv " + std::to_string(svc.port);
    return text + "a " + (svc.ipv4_addresses.empty() ? std::string{} : svc.ipv4_addresses.front());
}

mdnspp::monitor_options observing(change_log &log)
{
    mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [](const mdnspp::resolved_service &) {};
    opts.on_lost = [&log](const mdnspp::resolved_service &, mdnspp::loss_reason) { ++log.losses; };
    opts.on_updated = [&log](const mdnspp::resolved_service &svc, mdnspp::update_event ev, mdnspp::dns_type rtype)
    {
        log.events.push_back(describe(svc, ev, rtype));
    };
    return opts;
}

const char *const instance = "Move._http._tcp.local";

void establish(monitor_fixture &f)
{
    f.watch_and_start({"_http._tcp.local"});
    f.inject(response_packet({ptr_record("_http._tcp.local", instance, 4500),
                              srv_record(instance, "move.local", 8080, 4500),
                              a_record("move.local", "192.0.2.10", 4500)}));
    f.run_scheduler_for(seconds{2});
}
}

TEST_CASE("a same-origin SRV port change is visible at once and never lost", "[monitor][flush]")
{
    change_log log;
    monitor_fixture f{observing(log), no_refresh_options()};
    establish(f);

    f.inject_from(default_sender(), response_packet({srv_record(instance, "move.local", 9090, 4500)}));

    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].port == 9090);
    CHECK(log.events == std::vector<std::string>{"removed srv 8080", "added srv 9090"});

    f.run_scheduler_for(seconds{3});
    CHECK(log.losses == 0);
    CHECK(log.events.size() == 2);
    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].port == 9090);
}

TEST_CASE("a same-origin address change is visible at once", "[monitor][flush]")
{
    change_log log;
    monitor_fixture f{observing(log), no_refresh_options()};
    establish(f);

    f.inject_from(default_sender(), response_packet({a_record("move.local", "192.0.2.11", 4500)}));

    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.11"});
    CHECK(log.events == std::vector<std::string>{"removed a 192.0.2.10", "added a 192.0.2.11"});

    f.run_scheduler_for(seconds{3});
    CHECK(log.losses == 0);
    CHECK(log.events.size() == 2);
    CHECK(f.mon.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.11"});
}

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

struct replace_log
{
    std::vector<std::string> events;
    int32_t losses{};
};

mdnspp::monitor_options replace_options(replace_log &log)
{
    mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [](const mdnspp::resolved_service &) {};
    opts.on_lost = [&log](const mdnspp::resolved_service &, mdnspp::loss_reason) { ++log.losses; };
    opts.on_updated = [&log](const mdnspp::resolved_service &svc, mdnspp::update_event ev, mdnspp::dns_type rtype)
    {
        std::string kind = ev == mdnspp::update_event::added ? "added" : "removed";
        std::string record = rtype == mdnspp::dns_type::srv ? "srv" : "other";
        log.events.push_back(kind + " " + record + " " + std::to_string(svc.port));
    };
    return opts;
}

}

TEST_CASE("an SRV replaced from another origin is updated, never lost", "[monitor][flush]")
{
    replace_log log;
    monitor_fixture f{replace_options(log), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});
    f.inject(make_ptr_packet("_http._tcp.local", "Move._http._tcp.local", "move.local", "10.0.0.1"));
    f.run_scheduler_for(seconds{2});

    f.inject_from(second_sender(), response_packet({srv_record("Move._http._tcp.local", "move.local", 9090, 4500)}));
    f.run_scheduler_for(seconds{3});

    CHECK(log.losses == 0);
    CHECK(log.events == std::vector<std::string>{"removed srv 8080", "added srv 9090"});
    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].port == 9090);
}

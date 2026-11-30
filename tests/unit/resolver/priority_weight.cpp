#include "every_order.h"

#include "monitor/fixture.h"

#include "support/response_packets.h"

#include "mdnspp/records.h"
#include "mdnspp/resolved_service.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstdint>

namespace {

using std::chrono::seconds;
using namespace mdnspp::test_support;

const char *const type = "_http._tcp.local";
const char *const instance = "Move._http._tcp.local";

mdnspp::record_srv ranked(mdnspp::record_srv srv, uint16_t priority, uint16_t weight)
{
    srv.priority = priority;
    srv.weight = weight;
    return srv;
}

std::vector<mdnspp::mdns_record_variant> two_ranked_targets()
{
    return {ptr_record(type, instance, 4500),
            ranked(srv_record(instance, "host-a.local", 80, 4500), 3, 7),
            ranked(srv_record(instance, "host-b.local", 81, 4500), 5, 9),
            a_record("host-a.local", "192.0.2.1", 4500),
            a_record("host-b.local", "192.0.2.2", 4500)};
}

struct update_log
{
    std::vector<std::string> events;
};

mdnspp::monitor_options logging_options(update_log &log, std::vector<mdnspp::resolved_service> &found)
{
    mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [&found](const mdnspp::resolved_service &svc) { found.push_back(svc); };
    opts.on_updated = [&log](const mdnspp::resolved_service &svc, mdnspp::update_event ev, mdnspp::dns_type rtype)
    {
        if(rtype == mdnspp::dns_type::srv)
            log.events.push_back(std::string{ev == mdnspp::update_event::added ? "added " : "removed "} +
                                 std::to_string(svc.priority) + "/" + std::to_string(svc.weight));
    };
    return opts;
}

}

TEST_CASE("the monitor lists the anchor SRV's priority and weight", "[resolver_priority]")
{
    update_log log;
    std::vector<mdnspp::resolved_service> found;
    monitor_fixture f{logging_options(log, found), no_refresh_options()};
    f.watch_and_start({type});

    f.inject(response_packet(two_ranked_targets()));
    f.run_scheduler_for(seconds{2});

    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].hostname == "host-a.local");
    CHECK(f.mon.services()[0].priority == 3);
    CHECK(f.mon.services()[0].weight == 7);
    REQUIRE(found.size() == 1);
    CHECK(found[0].hostname == "host-a.local");
    CHECK(found[0].priority == 3);
    CHECK(found[0].weight == 7);
}

TEST_CASE("aggregate() reports the anchor SRV's priority and weight in every order", "[resolver_priority]")
{
    auto result = resolved_in_every_order(two_ranked_targets(), 120);

    REQUIRE(result.size() == 1);
    CHECK(result[0].hostname == "host-a.local");
    CHECK(result[0].priority == 3);
    CHECK(result[0].weight == 7);
}

TEST_CASE("a changed weight alone removes then adds the SRV", "[resolver_priority]")
{
    update_log log;
    std::vector<mdnspp::resolved_service> found;
    monitor_fixture f{logging_options(log, found), no_refresh_options()};
    f.watch_and_start({type});
    f.inject(response_packet({ptr_record(type, instance, 4500), srv_record(instance, "move.local", 8080, 4500),
                              a_record("move.local", "192.0.2.10", 4500)}));
    f.run_scheduler_for(seconds{2});

    f.inject_from(second_sender(), response_packet({ranked(srv_record(instance, "move.local", 8080, 4500), 0, 9)}));

    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].weight == 9);
    CHECK(log.events == std::vector<std::string>{"removed 0/0", "added 0/9"});
}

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
    int32_t losses;

    replace_log()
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
    if(rtype == mdnspp::dns_type::a)
        return text + "a " + (svc.ipv4_addresses.empty() ? std::string{} : svc.ipv4_addresses.front());
    return text + (rtype == mdnspp::dns_type::txt ? "txt " : "other ") + std::to_string(svc.txt_entries.size());
}

mdnspp::monitor_options replace_options(replace_log &log)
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
                              txt_record(instance, {{"version", "1"}}, 4500),
                              a_record("move.local", "192.0.2.10", 4500)}));
    f.run_scheduler_for(seconds{2});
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

TEST_CASE("an SRV replaced from another origin is visible at once", "[monitor][flush]")
{
    replace_log log;
    monitor_fixture f{replace_options(log), no_refresh_options()};
    establish(f);

    f.inject_from(second_sender(), response_packet({srv_record(instance, "move.local", 9090, 4500)}));

    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].port == 9090);
    CHECK(log.events == std::vector<std::string>{"removed srv 8080", "added srv 9090"});
}

TEST_CASE("an address replaced from another origin is removed before the new one is added", "[monitor][flush]")
{
    replace_log log;
    monitor_fixture f{replace_options(log), no_refresh_options()};
    establish(f);

    f.inject_from(second_sender(), response_packet({a_record("move.local", "192.0.2.11", 4500)}));
    const std::vector<std::string> now{"removed a 192.0.2.10", "added a 192.0.2.11"};
    CHECK(log.events == now);

    f.run_scheduler_for(seconds{3});
    CHECK(log.events == now);
    CHECK(f.mon.services()[0].ipv4_addresses == std::vector<std::string>{"192.0.2.11"});
}

TEST_CASE("a TXT record replaced from another origin replaces the entries at once", "[monitor][flush]")
{
    replace_log log;
    monitor_fixture f{replace_options(log), no_refresh_options()};
    establish(f);

    f.inject_from(second_sender(), response_packet({txt_record(instance, {{"version", "2"}}, 4500)}));

    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].txt_entries == std::vector<mdnspp::service_txt>{{"version", "2"}});
    CHECK(log.events == std::vector<std::string>{"removed txt 1", "added txt 1"});
}

TEST_CASE("a rescued SRV counts again beside its replacement", "[monitor][flush]")
{
    replace_log log;
    monitor_fixture f{replace_options(log), no_refresh_options()};
    establish(f);
    f.inject_from(second_sender(), response_packet({srv_record(instance, "move.local", 9090, 4500)}));
    log.events.clear();

    f.run_scheduler_for(std::chrono::milliseconds{300});
    f.inject(response_packet({srv_record(instance, "move.local", 8080, 4500)}));
    f.run_scheduler_for(seconds{2});

    CHECK(log.losses == 0);
    CHECK(log.events == std::vector<std::string>{"removed srv 9090", "added srv 8080"});
    REQUIRE(f.mon.services().size() == 1);
    CHECK(f.mon.services()[0].port == 8080);
}

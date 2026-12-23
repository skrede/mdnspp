#include "fixture.h"

#include "support/permutations.h"
#include "support/response_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <set>
#include <chrono>
#include <string>
#include <vector>
#include <cstdint>

namespace {

using namespace mdnspp::test_support;
using std::chrono::seconds;
using records = std::vector<mdnspp::mdns_record_variant>;

struct outcome
{
    std::vector<std::string> log;
    std::string state;

    bool operator==(const outcome &) const = default;
};

std::string describe(const mdnspp::resolved_service &svc)
{
    std::string text = svc.hostname.str() + ":" + std::to_string(svc.port);
    for(const std::string &address : svc.ipv4_addresses)
        text += " " + address;
    for(const mdnspp::service_txt &entry : svc.txt_entries)
        text += " " + entry.key + "=" + entry.value.value_or("");
    return text;
}

mdnspp::monitor_options logging_options(std::vector<std::string> &log)
{
    mdnspp::monitor_options opts = mode_options(mdnspp::monitor_mode::observe);
    opts.on_found = [&log](const mdnspp::resolved_service &svc) { log.push_back("found " + describe(svc)); };
    opts.on_lost = [&log](const mdnspp::resolved_service &, mdnspp::loss_reason) { log.push_back("lost"); };
    opts.on_updated = [&log](const mdnspp::resolved_service &svc, mdnspp::update_event ev, mdnspp::dns_type type)
    {
        std::string kind = ev == mdnspp::update_event::added ? "added " : "removed ";
        log.push_back(kind + std::to_string(static_cast<uint16_t>(type)) + " " + describe(svc));
    };
    return opts;
}

records established_records()
{
    return {ptr_record("_http._tcp.local", "Svc._http._tcp.local", 4500),
            srv_record("Svc._http._tcp.local", "host-a.local", 8080, 4500),
            txt_record("Svc._http._tcp.local", {{"version", "1"}}, 4500),
            a_record("host-a.local", "192.0.2.10", 4500)};
}

outcome run_order(const records &incoming, bool established)
{
    outcome result;
    monitor_fixture f{logging_options(result.log), no_refresh_options()};
    f.watch_and_start({"_http._tcp.local"});
    if(established)
    {
        f.inject(response_packet(established_records()));
        f.run_scheduler_for(seconds{2});
    }
    f.inject_from(established ? second_sender() : default_sender(), response_packet(incoming));
    for(const auto &svc : f.mon.services())
        result.state += describe(svc) + "; ";
    return result;
}

std::vector<outcome> outcomes_of(const records &items, bool established)
{
    std::vector<outcome> outcomes;
    for_each_order(items, [&](const records &order) { outcomes.push_back(run_order(order, established)); });
    return outcomes;
}

void check_all_equal(const std::vector<outcome> &outcomes)
{
    for(const outcome &each : outcomes)
    {
        CHECK(each.log == outcomes[0].log);
        CHECK(each.state == outcomes[0].state);
    }
}

}

TEST_CASE("for_each_order visits every order of four items exactly once", "[monitor][permute]")
{
    std::set<std::vector<int32_t>> seen;
    std::size_t calls = 0;

    for_each_order(std::vector<int32_t>{1, 2, 3, 4}, [&](const std::vector<int32_t> &order) {
        seen.insert(order);
        ++calls;
    });

    CHECK(calls == 24);
    CHECK(seen.size() == 24);
}

TEST_CASE("for_each_order samples above six items with a reproducible seed", "[monitor][permute]")
{
    std::vector<std::vector<int32_t>> first;
    std::vector<std::vector<int32_t>> second;
    std::vector<int32_t> items{1, 2, 3, 4, 5, 6, 7};

    for_each_order(items, [&](const std::vector<int32_t> &order) { first.push_back(order); }, 20, 7);
    for_each_order(items, [&](const std::vector<int32_t> &order) { second.push_back(order); }, 20, 7);

    CHECK(first.size() == 20);
    CHECK(first == second);
}

TEST_CASE("a new instance's records resolve to one found in every packet order", "[monitor][permute]")
{
    auto outcomes = outcomes_of(established_records(), false);

    REQUIRE(outcomes.size() == 24);
    CHECK(outcomes[0].log == std::vector<std::string>{"found host-a.local.:8080 192.0.2.10 version=1"});
    CHECK(outcomes[0].state == "host-a.local.:8080 192.0.2.10 version=1; ");
    check_all_equal(outcomes);
}

TEST_CASE("a replacement packet resolves the same in every record order", "[monitor][permute]")
{
    auto outcomes = outcomes_of({srv_record("Svc._http._tcp.local", "host-b.local", 9090, 4500),
                                 a_record("host-b.local", "192.0.2.11", 4500),
                                 txt_record("Svc._http._tcp.local", {{"version", "2"}}, 4500)}, true);

    REQUIRE(outcomes.size() == 6);
    const std::string moved = "host-b.local.:9090 192.0.2.11 version=2";
    const std::string before = "host-a.local.:8080 192.0.2.10 version=1";
    CHECK(outcomes[0].log == std::vector<std::string>{
        "found " + before, "removed 33 " + before, "removed 16 " + before, "removed 1 " + before, "added 33 " + moved,
        "added 16 " + moved, "added 1 " + moved});
    check_all_equal(outcomes);
}

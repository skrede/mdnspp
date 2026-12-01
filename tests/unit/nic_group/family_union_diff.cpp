#include "mdnspp/dns_name.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/resolved_service.h"

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/nic_family_union.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <string>
#include <vector>
#include <optional>

using namespace mdnspp;
using detail::nic_family_union;

namespace {

constexpr address_family v4 = address_family::ipv4;
constexpr address_family v6 = address_family::ipv6;

std::string describe(const resolved_service &svc)
{
    std::string text = svc.instance_name.str();
    for(const auto &address : svc.ipv4_addresses)
        text += " " + address;
    for(const auto &address : svc.ipv6_addresses)
        text += " " + address;
    return text;
}

std::string type_name(dns_type type)
{
    return type == dns_type::a ? "a " : type == dns_type::aaaa ? "aaaa " : "other ";
}

resolved_service service(std::string v4_address, std::string v6_address = {})
{
    resolved_service svc;
    svc.instance_name = dns_name("svc.local.");
    svc.hostname = dns_name("host.local.");
    svc.port = 8080;
    if(!v4_address.empty())
        svc.ipv4_addresses = {v4_address};
    if(!v6_address.empty())
        svc.ipv6_addresses = {v6_address};
    return svc;
}

struct reading_union
{
    reading_union()
        : fan_in{[this](const resolved_service &svc) { log.push_back("found " + describe(svc)); },
                 [this](const resolved_service &svc, update_event event, dns_type type)
                 {
                     log.push_back(std::string{event == update_event::added ? "added " : "removed "} +
                                   type_name(type) + describe(svc));
                 },
                 [](const resolved_service &, loss_reason) {}}
    {
        fan_in.attach(v4, [this](const dns_name &) { return state_v4; });
        fan_in.attach(v6, [this](const dns_name &) { return state_v6; });
    }

    std::vector<std::string> log;
    std::optional<resolved_service> state_v4;
    std::optional<resolved_service> state_v6;
    nic_family_union fan_in;
};

}

TEST_CASE("a reader's state replaces the payload of a removed event", "[nic_group][family_union_diff]")
{
    reading_union e;
    e.state_v4 = service("192.0.2.10");
    e.fan_in.found(v4, service("192.0.2.10"));

    e.state_v4 = service("192.0.2.11");
    e.fan_in.updated(v4, service("192.0.2.10"), update_event::removed, dns_type::a);
    e.fan_in.updated(v4, service("192.0.2.11"), update_event::added, dns_type::a);

    CHECK(e.log == std::vector<std::string>{"found svc.local. 192.0.2.10", "removed a svc.local. 192.0.2.10",
                                            "added a svc.local. 192.0.2.11"});
}

TEST_CASE("a family that no longer lists the instance keeps its view and nothing is forwarded",
          "[nic_group][family_union_diff]")
{
    reading_union e;
    e.state_v4 = service("192.0.2.10");
    e.state_v6 = service("", "2001:db8::10");
    e.fan_in.found(v4, *e.state_v4);
    e.fan_in.found(v6, *e.state_v6);

    e.state_v4.reset();
    e.fan_in.updated(v4, service("192.0.2.10"), update_event::removed, dns_type::srv);
    CHECK(e.log.size() == 2);

    e.fan_in.lost(v6, *e.state_v6, loss_reason::goodbye);
    CHECK(e.log.back() == "removed aaaa svc.local. 192.0.2.10 2001:db8::10");
}

TEST_CASE("a replacement in one family forwards removed with the old united state then added with the new",
          "[nic_group][family_union_diff]")
{
    reading_union e;
    e.state_v4 = service("192.0.2.10");
    e.state_v6 = service("", "2001:db8::10");
    e.fan_in.found(v4, *e.state_v4);
    e.fan_in.found(v6, *e.state_v6);
    e.log.clear();

    e.state_v6 = service("", "2001:db8::11");
    e.fan_in.updated(v6, service("", "2001:db8::10"), update_event::removed, dns_type::aaaa);
    e.fan_in.updated(v6, *e.state_v6, update_event::added, dns_type::aaaa);

    CHECK(e.log == std::vector<std::string>{"removed aaaa svc.local. 192.0.2.10 2001:db8::10",
                                            "added aaaa svc.local. 192.0.2.10 2001:db8::11"});
}

TEST_CASE("nic_family_union survives an updated callback that destroys it between two forwarded changes",
          "[nic_group][family_union_diff]")
{
    std::vector<std::string> log;
    std::unique_ptr<nic_family_union> fan_in;
    fan_in = std::make_unique<nic_family_union>(
        [](const resolved_service &) {},
        [&](const resolved_service &svc, update_event event, dns_type type)
        {
            log.push_back(std::string{event == update_event::added ? "added " : "removed "} + type_name(type) +
                          describe(svc));
            fan_in.reset();
        },
        [](const resolved_service &, loss_reason) {});
    fan_in->found(v4, service("192.0.2.10"));

    fan_in->updated(v4, service("192.0.2.11"), update_event::added, dns_type::a);

    CHECK(log == std::vector<std::string>{"removed a svc.local. 192.0.2.10"});
    CHECK(!fan_in);
}

TEST_CASE("a union of two families lists its addresses sorted", "[nic_group][family_union_diff]")
{
    reading_union e;
    e.state_v4 = service("192.0.2.20");
    e.state_v6 = service("192.0.2.10");
    e.fan_in.found(v4, *e.state_v4);
    e.fan_in.found(v6, *e.state_v6);

    CHECK(e.log == std::vector<std::string>{"found svc.local. 192.0.2.20",
                                            "added a svc.local. 192.0.2.10 192.0.2.20"});
}

TEST_CASE("an unchanged address set in another family order fires nothing", "[nic_group][family_union_diff]")
{
    reading_union e;
    e.state_v4 = service("192.0.2.20");
    e.state_v6 = service("192.0.2.10");
    e.fan_in.found(v4, *e.state_v4);
    e.fan_in.found(v6, *e.state_v6);
    e.log.clear();

    e.state_v4->ipv4_addresses = {"192.0.2.10", "192.0.2.20"};
    e.fan_in.updated(v4, *e.state_v4, update_event::added, dns_type::a);

    CHECK(e.log.empty());
}

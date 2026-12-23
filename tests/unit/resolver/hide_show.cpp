#include "monitor_detail/reconcile_rig.h"

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using lines = std::vector<std::string>;

const std::string host{"host.local."};

std::string found_line() { return "found " + instance_name; }

lines removals() { return {"updated removed srv", "updated removed txt", "updated removed a", "updated removed aaaa"}; }

lines additions() { return {"updated added srv", "updated added txt", "updated added a", "updated added aaaa"}; }

lines concat(lines first, const lines &second)
{
    first.insert(first.end(), second.begin(), second.end());
    return first;
}

std::vector<mdns_record_variant> addresses(uint32_t ttl = 120)
{
    return {make_a_record(host, "192.0.2.10", ttl), make_aaaa(host, "2001:db8::10", ttl)};
}

void establish(reconcile_rig &rig, uint32_t srv_ttl = 120, uint32_t address_ttl = 120)
{
    rig.watch(service_type);
    std::vector<mdns_record_variant> records{make_ptr_record(service_type, instance_name),
                                             make_srv(instance_name, host, 8080, srv_ttl),
                                             make_txt(instance_name, {service_txt{"path", "/"}})};
    for(auto &address : addresses(address_ttl))
        records.push_back(std::move(address));
    rig.receive(records);
}

void require_state_in(const reconcile_rig &rig, std::size_t first, std::size_t last)
{
    for(std::size_t i = first; i <= last; ++i)
    {
        const auto &service = rig.payloads[i];
        CHECK(service.port == 8080);
        CHECK(service.hostname == host);
        CHECK(service.txt_entries == std::vector<service_txt>{service_txt{"path", "/"}});
        CHECK(service.ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
        CHECK(service.ipv6_addresses == std::vector<std::string>{"2001:db8::10"});
    }
}

}

TEST_CASE("an instance that loses its SRV is hidden with removed events for every record type it had",
          "[resolver_hide_show]")
{
    reconcile_rig rig;
    establish(rig, 2);

    rig.advance_and_sweep(2s);

    REQUIRE(rig.log == concat({found_line()}, removals()));
    require_state_in(rig, 1, 4);
    CHECK(rig.rec.services().empty());
}

TEST_CASE("an instance that loses its last address is hidden with removed events for every record type it had",
          "[resolver_hide_show]")
{
    reconcile_rig rig;
    establish(rig, 120, 2);

    rig.advance_and_sweep(2s);

    REQUIRE(rig.log == concat({found_line()}, removals()));
    require_state_in(rig, 1, 4);
    CHECK(rig.rec.services().empty());
}

TEST_CASE("an instance whose SRV returns is added back for every record type it has", "[resolver_hide_show]")
{
    reconcile_rig rig;
    establish(rig, 2);
    rig.advance_and_sweep(2s);

    rig.receive({make_srv(instance_name, host, 8080)});

    REQUIRE(rig.log == concat(concat({found_line()}, removals()), additions()));
    require_state_in(rig, 5, 8);
    CHECK(rig.rec.services().size() == 1);
}

TEST_CASE("an instance whose addresses return is added back for every record type it has", "[resolver_hide_show]")
{
    reconcile_rig rig;
    establish(rig, 120, 2);
    rig.advance_and_sweep(2s);

    rig.receive(addresses());

    REQUIRE(rig.log == concat(concat({found_line()}, removals()), additions()));
    require_state_in(rig, 5, 8);
    CHECK(rig.rec.services().size() == 1);
}

TEST_CASE("a hide and the following show leave a per-type consumer with its set", "[resolver_hide_show]")
{
    reconcile_rig rig;
    establish(rig, 120, 2);
    rig.advance_and_sweep(2s);
    rig.receive(addresses());

    std::vector<std::string> removed;
    std::vector<std::string> added;
    for(const auto &line : rig.log)
    {
        if(line.starts_with("updated removed "))
            removed.push_back(line.substr(16));
        if(line.starts_with("updated added "))
            added.push_back(line.substr(14));
    }

    CHECK(removed == added);
}

TEST_CASE("an instance without TXT entries or IPv6 is hidden and shown without those types", "[resolver_hide_show]")
{
    reconcile_rig rig;
    rig.watch(service_type);
    rig.receive({make_ptr_record(service_type, instance_name), make_srv(instance_name, host, 8080, 2),
                 make_a_record(host, "192.0.2.10")});

    rig.advance_and_sweep(2s);
    rig.receive({make_srv(instance_name, host, 8080)});

    REQUIRE(rig.log == lines{found_line(), "updated removed srv", "updated removed a", "updated added srv",
                             "updated added a"});
    CHECK(rig.payloads[3].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
}

TEST_CASE("a hidden instance reports nothing while it stays incomplete", "[resolver_hide_show]")
{
    reconcile_rig rig;
    establish(rig, 2);
    rig.advance_and_sweep(2s);
    const auto before = rig.log;

    rig.receive({make_txt(instance_name, {service_txt{"path", "/"}, service_txt{"v", "2"}})});

    CHECK(rig.log == before);
    CHECK(rig.rec.services().empty());
}

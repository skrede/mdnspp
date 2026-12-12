#include "fixture.h"
#include "protocol_helpers.h"

#include "mdnspp/endpoint.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"
#include "mdnspp/network_interface.h"

#include "mdnspp/detail/interface_resolve.h"
#include "mdnspp/detail/advertised_addresses.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

service_info made(service_make_options opts)
{
    auto info = service_info::make("MyService", "_http._tcp", 8080, std::move(opts));
    REQUIRE(info.has_value());
    return *std::move(info);
}

service_make_options owned_with(std::vector<ip_address> addresses)
{
    return {.hostname = "myhost.local.", .addresses = std::move(addresses)};
}

void append_answered(std::vector<std::string> &addresses, const std::vector<std::byte> &packet)
{
    const std::vector<mdns_record_variant> records = parse_response(packet);
    for(std::size_t i = 0; i < ancount_of(packet) && i < records.size(); ++i)
    {
        if(const auto *a = std::get_if<record_a>(&records[i]))
            addresses.push_back(a->address_string);
        else if(const auto *aaaa = std::get_if<record_aaaa>(&records[i]))
            addresses.push_back(aaaa->address_string);
    }
}

std::vector<std::string> answered_addresses(const service_info &info, dns_type qtype)
{
    server_fixture f{info};
    f.go_live();
    f.clear_sent();
    f.inject(endpoint{"192.168.1.50", 5353}, build_dns_query("myhost.local.", qtype));
    std::vector<std::string> addresses;
    for(const auto &packet : response_packets(f.sent()))
        append_answered(addresses, packet);
    return addresses;
}

service_info resolved_on_dual_stack_link(std::vector<ip_address> configured)
{
    network_interface nic;
    nic.name = "eth0";
    nic.index = 2;
    nic.addresses = {{make_ip_address("10.0.0.2"), 24}, {make_ip_address("fe80::2"), 64}};
    service_info info = made(owned_with(std::move(configured)));
    resolve_advertised_addresses(interface_binding{}, announcing_link{&nic, true}, info);
    return info;
}

}

TEST_CASE("a service made with both families keeps them in order and answers with exactly them",
          "[server][address_field]")
{
    const service_info info = made(owned_with({make_ip_address("192.0.2.10"), make_ip_address("2001:db8::1")}));

    CHECK(info.addresses == std::vector{make_ip_address("192.0.2.10"), make_ip_address("2001:db8::1")});
    CHECK_FALSE(info.auto_address);
    CHECK(answered_addresses(info, dns_type::a) == std::vector<std::string>{"192.0.2.10"});
    CHECK(answered_addresses(info, dns_type::aaaa) == std::vector<std::string>{"2001:db8::1"});
}

TEST_CASE("a service made without an address of each family resolves the missing ones", "[server][address_field]")
{
    CHECK(made(owned_with({make_ip_address("192.0.2.10")})).auto_address);
    CHECK(made(owned_with({make_ip_address("2001:db8::1")})).auto_address);
    CHECK(made(owned_with({})).auto_address);
}

TEST_CASE("an external host or a host that does not advertise addresses holds no address", "[server][address_field]")
{
    const std::vector<ip_address> both{make_ip_address("192.0.2.10"), make_ip_address("2001:db8::1")};
    const service_info external = made({.addresses = both});
    const service_info silent = made({.hostname = "myhost.local.", .addresses = both, .advertise_addresses = false});

    CHECK(external.addresses.empty());
    CHECK_FALSE(external.auto_address);
    CHECK(silent.addresses.empty());
    CHECK_FALSE(silent.auto_address);
}

TEST_CASE("resolution fills only the missing family and keeps the configured address first", "[server][address_field]")
{
    CHECK(resolved_on_dual_stack_link({make_ip_address("192.0.2.10")}).addresses
          == std::vector{make_ip_address("192.0.2.10"), make_ip_address("fe80::2")});
    CHECK(resolved_on_dual_stack_link({make_ip_address("2001:db8::1")}).addresses
          == std::vector{make_ip_address("2001:db8::1"), make_ip_address("10.0.0.2")});
    CHECK(resolved_on_dual_stack_link({}).addresses
          == std::vector{make_ip_address("10.0.0.2"), make_ip_address("fe80::2")});
}

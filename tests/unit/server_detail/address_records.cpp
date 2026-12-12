#include "helpers.h"
#include "response_helpers.h"

#include "mdnspp/ip_address.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/server_own_rdata.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_query_match.h"
#include "mdnspp/detail/server_record_match.h"
#include "mdnspp/detail/server_response_aggregation.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <chrono>
#include <vector>
#include <cstddef>
#include <iterator>
#include <algorithm>
#include <string_view>
#include <system_error>
#include <initializer_list>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

std::vector<ip_address> addresses_of(std::initializer_list<std::string_view> texts)
{
    std::vector<ip_address> addresses;
    for(const std::string_view text : texts)
        addresses.push_back(make_ip_address(text));
    return addresses;
}

std::vector<std::byte> rdata_of(std::string_view text)
{
    const ip_address address = make_ip_address(text);
    const auto bytes = std::span{address.bytes}.first(address.family == address_family::ipv4 ? 4 : 16);
    return {bytes.begin(), bytes.end()};
}

std::vector<std::byte> host_owner()
{
    return *encode_dns_name("myhost.local.");
}

service_options distinct_address_ttls()
{
    service_options opts;
    opts.a_ttl = std::chrono::seconds{90};
    opts.aaaa_ttl = std::chrono::seconds{75};
    return opts;
}

std::vector<server_record> address_records_of(const std::vector<server_record> &records)
{
    std::vector<server_record> out;
    std::ranges::copy_if(records, std::back_inserter(out), [](const server_record &record)
    {
        return record.rtype == dns_type::a || record.rtype == dns_type::aaaa;
    });
    return out;
}

}

TEST_CASE("address records follow the input order, one per address, with the TTL of their family",
          "[server][addresses]")
{
    const auto owner = host_owner();
    std::vector<server_record> records;
    add_address_records(records, owner, addresses_of({"192.0.2.10", "192.0.2.11", "2001:db8::1"}),
                        distinct_address_ttls());

    REQUIRE(records.size() == 3);
    CHECK(records[0] == server_record{owner, dns_type::a, rdata_of("192.0.2.10"), 90, false});
    CHECK(records[1] == server_record{owner, dns_type::a, rdata_of("192.0.2.11"), 90, false});
    CHECK(records[2] == server_record{owner, dns_type::aaaa, rdata_of("2001:db8::1"), 75, false});
}

TEST_CASE("address records keep an IPv6-first input order", "[server][addresses]")
{
    std::vector<server_record> records;
    add_address_records(records, host_owner(), addresses_of({"2001:db8::1", "192.0.2.10"}), distinct_address_ttls());

    REQUIRE(records.size() == 2);
    CHECK(records[0].rtype == dns_type::aaaa);
    CHECK(records[1].rtype == dns_type::a);
}

TEST_CASE("an address record from a list equals the one a configured address produces", "[server][addresses]")
{
    service_info info = make_test_info();
    info.addresses = addresses_of({"192.0.2.10", "2001:db8::1"});
    const service_options opts = distinct_address_ttls();

    std::vector<server_record> listed;
    add_address_records(listed, host_owner(), addresses_of({"192.0.2.10", "2001:db8::1"}), opts);

    CHECK(address_records_of(service_records(info, opts)) == listed);
}

TEST_CASE("an address text that does not parse is rejected before it can be configured", "[server][addresses]")
{
    std::error_code ec;
    make_ip_address("192.0.2.256", ec);
    CHECK(ec == make_error_code(mdns_error::invalid_ipv4_address));
    make_ip_address("fe80::1%1", ec);
    CHECK(ec == make_error_code(mdns_error::invalid_ipv6_address));
}

TEST_CASE("a service with one configured IPv4 address answers an A query with exactly that address",
          "[server][addresses]")
{
    service_info info = make_test_info();
    info.addresses = addresses_of({"192.0.2.10"});
    answer_plan plan;
    plan.a = true;

    const auto packed = build_answer_packets(info, plan, service_options{});
    REQUIRE(packed.packets.size() == 1);
    const auto rrs = collect_rrs(packed.packets.front());
    const auto answers_a = std::ranges::count_if(rrs, [](const parsed_rr &rr)
    {
        return rr.in_answer_section && rr.rtype == to_underlying(dns_type::a);
    });
    CHECK(answers_a == 1);
    const parsed_rr *a = find_rr(rrs, dns_type::a);
    REQUIRE(a != nullptr);
    CHECK(a->rdata == rdata_of("192.0.2.10"));
}

TEST_CASE("an address is ours when it equals any of our addresses of its family", "[server][addresses]")
{
    const auto ours = addresses_of({"192.0.2.10", "192.0.2.11", "2001:db8::1"});

    CHECK(address_matches_ours("192.0.2.10", address_family::ipv4, ours));
    CHECK(address_matches_ours("192.0.2.11", address_family::ipv4, ours));
    CHECK_FALSE(address_matches_ours("192.0.2.12", address_family::ipv4, ours));
    CHECK(address_matches_ours("2001:db8::1", address_family::ipv6, ours));
    CHECK_FALSE(address_matches_ours("2001:db8::1", address_family::ipv4, ours));
    CHECK(owns_address(ours, address_family::ipv4, rdata_of("192.0.2.11")));
    CHECK_FALSE(owns_address(ours, address_family::ipv4, rdata_of("192.0.2.12")));
    CHECK_FALSE(owns_address(ours, address_family::ipv6, rdata_of("192.0.2.10")));
}

TEST_CASE("a probe proposes one address record per address", "[server][addresses][probe]")
{
    const auto owner = host_owner();
    std::vector<proposed_record> proposed;
    append_proposed_addresses(proposed, addresses_of({"192.0.2.10", "192.0.2.11"}), owner);

    REQUIRE(proposed.size() == 2);
    CHECK(proposed[0].rtype == dns_type::a);
    CHECK(proposed[0].rdata == rdata_of("192.0.2.10"));
    CHECK(proposed[1].rtype == dns_type::a);
    CHECK(proposed[1].rdata == rdata_of("192.0.2.11"));
    CHECK(proposed[1].owner == owner);
}

TEST_CASE("the hostname plan and query matching see a family only when the host holds an address of it",
          "[server][addresses]")
{
    service_info info = make_test_info();
    info.addresses.push_back(make_ip_address("2001:db8::1"));
    const auto planned = [&info](dns_type qtype)
    {
        answer_plan plan;
        plan_hostname_question(plan, qtype, info);
        return plan;
    };
    CHECK((planned(dns_type::any).a && planned(dns_type::any).aaaa));
    CHECK((has_record_type(dns_type::a, info) && has_record_type(dns_type::aaaa, info)));

    info.addresses.clear();
    CHECK_FALSE((planned(dns_type::any).a || planned(dns_type::any).aaaa));
    CHECK(planned(dns_type::a).nsec_hostname);
    CHECK_FALSE((has_record_type(dns_type::a, info) || has_record_type(dns_type::aaaa, info)));
}

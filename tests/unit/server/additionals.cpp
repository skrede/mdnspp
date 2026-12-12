#include "fixture.h"
#include "protocol_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr std::string_view host_name = "myhost.local.";

endpoint peer()
{
    return endpoint{"192.168.1.50", 5353};
}

endpoint legacy_peer()
{
    return endpoint{"10.0.0.1", 40000};
}

template <typename Record>
std::size_t count_in(const std::vector<std::byte> &packet, std::size_t first, std::size_t last)
{
    const auto records = parse_response(packet);
    std::size_t count = 0;
    for(std::size_t i = first; i < last && i < records.size(); ++i)
        if(std::holds_alternative<Record>(records[i]))
            ++count;
    return count;
}

template <typename Record>
std::size_t answered(const std::vector<std::byte> &packet)
{
    return count_in<Record>(packet, 0, ancount_of(packet));
}

template <typename Record>
std::size_t added(const std::vector<std::byte> &packet)
{
    return count_in<Record>(packet, std::size_t{ancount_of(packet)} + nscount_of(packet), SIZE_MAX);
}

std::vector<std::byte> only_response_to(server_fixture &f, const endpoint &dest)
{
    std::vector<std::vector<std::byte>> found;
    for(const auto &sp : f.sent())
    {
        if(sp.dest == dest && (flags_of(sp) & 0x8400) == 0x8400)
            found.push_back(sp.data);
    }
    REQUIRE(found.size() == 1);
    return found.front();
}

server_fixture &live(server_fixture &f)
{
    f.go_live();
    f.clear_sent();
    return f;
}

}

TEST_CASE("an A query to a dual-stack host answers A and adds AAAA", "[server_additionals]")
{
    server_fixture f{make_dual_stack_service()};
    live(f);

    f.inject(peer(), build_dns_query(host_name, dns_type::a));
    const auto packet = only_response_to(f, mdns_group());

    CHECK(answered<record_a>(packet) == 1);
    CHECK(answered<record_aaaa>(packet) == 0);
    CHECK(added<record_aaaa>(packet) == 1);
    CHECK(added<record_a>(packet) == 0);
}

TEST_CASE("an AAAA query to a dual-stack host answers AAAA and adds A", "[server_additionals]")
{
    server_fixture f{make_dual_stack_service()};
    live(f);

    f.inject(peer(), build_dns_query(host_name, dns_type::aaaa));
    const auto packet = only_response_to(f, mdns_group());

    CHECK(answered<record_aaaa>(packet) == 1);
    CHECK(added<record_a>(packet) == 1);
    CHECK(added<record_aaaa>(packet) == 0);
}

TEST_CASE("an ANY query for the hostname answers both families and repeats neither", "[server_additionals]")
{
    server_fixture f{make_dual_stack_service()};
    live(f);

    f.inject(peer(), build_dns_query(host_name, dns_type::any));
    const auto packet = only_response_to(f, mdns_group());

    CHECK(answered<record_a>(packet) == 1);
    CHECK(answered<record_aaaa>(packet) == 1);
    CHECK(arcount_of(packet) == 0);
}

TEST_CASE("a PTR query to a dual-stack host adds each address family once", "[server_additionals]")
{
    server_fixture f{make_dual_stack_service()};
    live(f);

    f.inject(peer(), make_ptr_query("_http._tcp.local."));
    f.server.delay_timer().fire();
    const auto packet = only_response_to(f, mdns_group());

    CHECK(added<record_a>(packet) == 1);
    CHECK(added<record_aaaa>(packet) == 1);
    CHECK(answered<record_a>(packet) == 0);
    CHECK(answered<record_aaaa>(packet) == 0);
}

TEST_CASE("a QU A query to a dual-stack host is answered by unicast with the AAAA additional",
          "[server_additionals]")
{
    server_fixture f{make_dual_stack_service()};
    live(f);

    f.inject(peer(), build_dns_query(host_name, dns_type::a, response_mode::unicast));
    const auto packet = only_response_to(f, peer());

    CHECK(answered<record_a>(packet) == 1);
    CHECK(added<record_aaaa>(packet) == 1);
}

TEST_CASE("a legacy A query to a dual-stack host carries the AAAA additional", "[server_additionals]")
{
    server_fixture f{make_dual_stack_service()};
    live(f);

    f.inject(legacy_peer(), build_dns_query(host_name, dns_type::a));
    const auto packet = only_response_to(f, legacy_peer());

    CHECK(answered<record_a>(packet) == 1);
    CHECK(added<record_aaaa>(packet) == 1);
}

TEST_CASE("an external dual-stack service answers no address query and adds no address record",
          "[server_additionals][ownership]")
{
    service_info info = make_dual_stack_service();
    info.host_ownership = mdnspp::host_ownership::external;
    server_fixture f{std::move(info)};
    live(f);

    f.inject(peer(), build_dns_query(host_name, dns_type::a));
    f.inject(peer(), build_dns_query(host_name, dns_type::aaaa));
    f.inject(peer(), make_ptr_query("_http._tcp.local."));
    f.server.delay_timer().fire();

    for(const auto &sp : f.sent())
    {
        CHECK_FALSE(contains_record<record_a>(sp.data));
        CHECK_FALSE(contains_record<record_aaaa>(sp.data));
    }
}

TEST_CASE("an A query to an IPv4-only host adds no AAAA record", "[server_additionals]")
{
    server_fixture f;
    live(f);

    f.inject(peer(), build_dns_query(host_name, dns_type::a));
    const auto packet = only_response_to(f, mdns_group());

    CHECK(answered<record_a>(packet) == 1);
    CHECK(arcount_of(packet) == 0);
    CHECK_FALSE(contains_record<record_aaaa>(packet));
}

TEST_CASE("an AAAA query to an IPv4-only host sends no address record", "[server_additionals]")
{
    server_fixture f;
    live(f);

    f.inject(peer(), build_dns_query(host_name, dns_type::aaaa));

    for(const auto &sp : f.sent())
        CHECK_FALSE(contains_record<record_a>(sp.data));
}

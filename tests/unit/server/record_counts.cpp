#include "fixture.h"
#include "query_helpers.h"
#include "protocol_helpers.h"

#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/response_packet.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr std::size_t unparseable = SIZE_MAX;

std::size_t records_after_questions(const std::vector<std::byte> &packet)
{
    std::span<const std::byte> data(packet);
    std::size_t offset = 12;
    for(uint16_t i = 0; i < read_u16_be(packet, 4); ++i)
    {
        if(!skip_dns_name(data, offset))
            return unparseable;
        offset += 4;
    }
    std::size_t records = 0;
    while(offset < data.size())
    {
        if(!skip_dns_name(data, offset) || offset + 10 > data.size())
            return unparseable;
        offset += std::size_t{10} + read_u16_be(packet, offset + 8);
        ++records;
    }
    return offset == data.size() ? records : unparseable;
}

std::size_t claimed_records(const std::vector<std::byte> &packet)
{
    return std::size_t{ancount_of(packet)} + nscount_of(packet) + arcount_of(packet);
}

void check_counts_match(const std::vector<std::byte> &packet)
{
    REQUIRE(packet.size() >= 12);
    CHECK(records_after_questions(packet) == claimed_records(packet));
}

service_info largest_probing_txt_service()
{
    service_info info = make_probe_sized_service(response_ceiling_payload);
    REQUIRE(probe_payload_size(info) <= response_ceiling_payload);
    return info;
}

}

TEST_CASE("a probe for a service whose TXT data exceeds 65535 bytes counts only the records it holds",
          "[server_record_counts]")
{
    auto probe = build_probe_query(make_large_txt_service(70000));

    REQUIRE_FALSE(probe.empty());
    check_counts_match(probe);
    CHECK(nscount_of(probe) == 2);
}

TEST_CASE("every packet a live server sends for oversized TXT data has counts that match its records",
          "[server_record_counts]")
{
    server_fixture f{largest_probing_txt_service()};
    f.go_live();
    f.clear_sent();
    f.inject(endpoint{"192.168.1.50", 5353}, build_dns_query("MyService._http._tcp.local.", dns_type::any));
    f.inject(endpoint{"192.168.1.50", 5353}, make_ptr_query("_http._tcp.local."));
    f.server.delay_timer().fire();
    f.inject(endpoint{"10.0.0.1", 40000}, build_dns_query("MyService._http._tcp.local.", dns_type::any));

    REQUIRE_FALSE(f.sent().empty());
    for(const auto &sp : f.sent())
        check_counts_match(sp.data);
}

TEST_CASE("every packet a live server sends before any query has counts that match its records",
          "[server_record_counts]")
{
    server_fixture f{largest_probing_txt_service()};
    f.go_live();

    REQUIRE_FALSE(f.sent().empty());
    for(const auto &sp : f.sent())
        check_counts_match(sp.data);
}

#include "fixture.h"
#include "query_helpers.h"
#include "protocol_helpers.h"

#include "mdnspp/detail/response_packet.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr std::size_t response_target = 1452;

endpoint peer()
{
    return endpoint{"192.168.1.50", 5353};
}

endpoint legacy_peer()
{
    return endpoint{"10.0.0.1", 40000};
}

std::vector<std::vector<std::byte>> packets_to(server_fixture &f, const endpoint &dest)
{
    std::vector<std::vector<std::byte>> packets;
    for(const auto &sp : f.sent())
    {
        if(sp.dest == dest && (flags_of(sp.data) & 0x8400) == 0x8400)
            packets.push_back(sp.data);
    }
    return packets;
}

std::vector<std::vector<std::byte>> multicast_packets(server_fixture &f)
{
    return packets_to(f, mdns_group());
}

template <typename Record>
bool is_flushed(const std::vector<std::byte> &packet)
{
    return contains_record_where<Record>(packet, [](const Record &r) { return r.cache_flush; });
}

// A legacy reply repeats every question (RFC 6762 section 6.7), so the padding pushes the TXT record past the ceiling.
std::vector<std::byte> query_with_echoed_padding()
{
    return make_multi_question_query({{"MyService._http._tcp.local.", dns_type::any, false},
                                      {"Padding1._http._tcp.local.", dns_type::a, false},
                                      {"Padding2._http._tcp.local.", dns_type::a, false},
                                      {"Padding3._http._tcp.local.", dns_type::a, false},
                                      {"Padding4._http._tcp.local.", dns_type::a, false},
                                      {"Padding5._http._tcp.local.", dns_type::a, false}});
}

void live_with_large_txt(server_fixture &f)
{
    f.go_live();
    f.clear_sent();
}

}

TEST_CASE("an ANY query for the instance name is answered by a burst of bounded packets", "[server_response_split]")
{
    server_fixture f{make_large_txt_service(1500)};
    live_with_large_txt(f);

    f.inject(peer(), build_dns_query("MyService._http._tcp.local.", dns_type::any));
    auto packets = multicast_packets(f);

    REQUIRE(packets.size() == 2);
    CHECK(contains_record<record_srv>(packets[0]));
    CHECK(contains_record<record_a>(packets[0]));
    CHECK_FALSE(contains_record<record_txt>(packets[0]));
    CHECK(contains_record<record_txt>(packets[1]));
    CHECK(ancount_of(packets[1]) == 1);
    CHECK(arcount_of(packets[1]) == 0);
}

TEST_CASE("a burst sets the cache-flush bit on every unique record and never TC", "[server_response_split]")
{
    server_fixture f{make_large_txt_service(1500)};
    live_with_large_txt(f);

    f.inject(peer(), build_dns_query("MyService._http._tcp.local.", dns_type::any));
    auto packets = multicast_packets(f);

    REQUIRE(packets.size() == 2);
    for(const auto &packet : packets)
        CHECK((flags_of(packet) & 0x0200) == 0);
    CHECK(is_flushed<record_srv>(packets[0]));
    CHECK(is_flushed<record_a>(packets[0]));
    CHECK(is_flushed<record_txt>(packets[1]));
}

TEST_CASE("an additional record set that does not fit the packet is left out whole", "[server_response_split]")
{
    server_fixture f{make_large_txt_service(1500)};
    live_with_large_txt(f);

    f.inject(peer(), make_ptr_query("_http._tcp.local."));
    f.server.delay_timer().fire();
    auto packets = multicast_packets(f);

    REQUIRE(packets.size() == 1);
    CHECK(packets[0].size() <= response_target);
    CHECK(contains_record<record_ptr>(packets[0]));
    CHECK(contains_record<record_srv>(packets[0]));
    CHECK(contains_record<record_a>(packets[0]));
    CHECK_FALSE(contains_record<record_txt>(packets[0]));
}

TEST_CASE("a small service still answers an ANY query with one packet", "[server_response_split]")
{
    server_fixture f;
    live_with_large_txt(f);

    f.inject(peer(), build_dns_query("MyService._http._tcp.local.", dns_type::any));
    auto packets = multicast_packets(f);

    REQUIRE(packets.size() == 1);
    CHECK(packets[0].size() <= response_target);
    CHECK(ancount_of(packets[0]) == 2);
}

TEST_CASE("a QU ANY query for the large instance is answered by unicast in two packets without TC",
          "[server_response_split]")
{
    server_fixture f{make_large_txt_service(1500)};
    live_with_large_txt(f);

    f.inject(peer(), build_dns_query("MyService._http._tcp.local.", dns_type::any, response_mode::unicast));
    auto packets = packets_to(f, peer());

    REQUIRE(packets.size() == 2);
    CHECK(multicast_packets(f).empty());
    for(const auto &packet : packets)
        CHECK((flags_of(packet) & 0x0200) == 0);
}

TEST_CASE("a legacy ANY query for the large instance gets one packet that sets TC", "[server_response_split]")
{
    server_fixture f{make_large_txt_service(1500)};
    live_with_large_txt(f);

    f.inject(legacy_peer(), build_dns_query("MyService._http._tcp.local.", dns_type::any));
    auto packets = packets_to(f, legacy_peer());

    REQUIRE(packets.size() == 1);
    CHECK(flags_of(packets[0]) == 0x8600);
    CHECK(read_u16_be(packets[0], 4) == 1);
    CHECK(contains_record<record_srv>(packets[0]));
    CHECK(contains_record<record_a>(packets[0]));
    CHECK_FALSE(contains_record<record_txt>(packets[0]));
}

TEST_CASE("a record above the packet ceiling is reported and the rest of the response is sent",
          "[server_response_split]")
{
    std::vector<std::pair<std::error_code, std::string>> errors;
    service_options opts;
    opts.on_error = [&](std::error_code ec, std::string_view context) { errors.emplace_back(ec, context); };
    server_fixture f{make_probe_sized_service(response_ceiling_payload), std::move(opts)};
    live_with_large_txt(f);
    errors.clear();

    f.inject(legacy_peer(), query_with_echoed_padding());
    auto packets = packets_to(f, legacy_peer());

    REQUIRE(packets.size() == 1);
    CHECK(flags_of(packets[0]) == 0x8600);
    CHECK(contains_record<record_srv>(packets[0]));
    REQUIRE(errors.size() == 1);
    CHECK(errors[0].first == std::make_error_code(std::errc::message_size));
    CHECK(errors[0].second == "record too large to send");
}

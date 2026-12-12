#include "fixture.h"
#include "protocol_helpers.h"

#include "mdnspp/endpoint.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"

#include "mdnspp/detail/ip_address_ops.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr std::size_t address_count = 120;

std::vector<ip_address> many_ipv6_addresses()
{
    std::vector<ip_address> addresses;
    for(std::size_t i = 1; i <= address_count; ++i)
    {
        ip_address address = make_ip_address("2001:db8::");
        address.bytes[15] = static_cast<std::byte>(i);
        addresses.push_back(address);
    }
    return addresses;
}

service_info many_address_service()
{
    service_info info = make_test_info();
    const std::vector<ip_address> extra = many_ipv6_addresses();
    info.addresses.insert(info.addresses.end(), extra.begin(), extra.end());
    return info;
}

std::vector<std::string> expected_texts()
{
    std::vector<std::string> texts;
    for(const ip_address &address : many_ipv6_addresses())
        texts.push_back(format_ip_address(address));
    std::ranges::sort(texts);
    return texts;
}

std::vector<std::string> aaaa_texts(const std::vector<std::vector<std::byte>> &packets)
{
    std::vector<std::string> texts;
    for(const auto &packet : packets)
    {
        for(const auto &rv : parse_response(packet))
        {
            if(const auto *aaaa = std::get_if<record_aaaa>(&rv))
                texts.push_back(aaaa->address_string);
        }
    }
    std::ranges::sort(texts);
    return texts;
}

std::size_t aaaa_answer_runs(const std::vector<std::vector<std::byte>> &packets)
{
    std::size_t runs = 0;
    bool in_run = false;
    for(const auto &packet : packets)
    {
        const std::vector<mdns_record_variant> records = parse_response(packet);
        for(std::size_t i = 0; i < records.size() && i < ancount_of(packet); ++i)
        {
            const bool is_aaaa = std::holds_alternative<record_aaaa>(records[i]);
            runs += is_aaaa && !in_run ? 1 : 0;
            in_run = is_aaaa;
        }
    }
    return runs;
}

void check_whole_flushed_set(const std::vector<std::vector<std::byte>> &packets)
{
    CHECK(packets.size() > 1);
    CHECK(every_packet_bounded(packets));
    CHECK(aaaa_texts(packets) == expected_texts());
    CHECK(count_flushed<record_aaaa>(packets) == address_count);
    CHECK(aaaa_answer_runs(packets) == 1);
}

}

TEST_CASE("an AAAA answer of 120 addresses is spread over bounded packets with the cache-flush bit on every record",
          "[server][address_burst]")
{
    server_fixture f{many_address_service()};
    f.go_live();
    f.clear_sent();
    f.inject(endpoint{"192.168.1.50", 5353}, build_dns_query("myhost.local.", dns_type::aaaa));
    check_whole_flushed_set(response_packets(f.sent()));
}

TEST_CASE("the first announcement keeps 120 AAAA records together in consecutive packets", "[server][address_burst]")
{
    server_fixture f{many_address_service()};
    f.start();
    f.finish_probing();
    check_whole_flushed_set(response_packets(f.sent()));
}

TEST_CASE("a PTR answer leaves out an AAAA additional set too large to fit whole", "[server][address_burst]")
{
    server_fixture f{many_address_service()};
    f.go_live();
    f.clear_sent();
    f.inject(endpoint{"192.168.1.50", 5353}, make_ptr_query("_http._tcp.local."));
    f.server.delay_timer().fire();
    const std::vector<std::vector<std::byte>> packets = response_packets(f.sent());
    REQUIRE_FALSE(packets.empty());
    CHECK(aaaa_texts(packets).empty());
    CHECK(count_records<record_a>(packets, "myhost.local.") == 1);
}

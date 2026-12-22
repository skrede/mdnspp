#include "helpers.h"

#include "support/query_packets.h"

#include "mdnspp/detail/dns_frame.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <algorithm>

using mdnspp::detail::build_dns_query_tc;

static uint16_t packet_ancount(const std::vector<std::byte> &pkt)
{
    if(pkt.size() < 8) return 0;
    return ::read_u16_be(pkt, 6);
}

// Reads records until the packet ends, so an ancount that disagrees with the encoded answers shows as a mismatch.
static uint16_t encoded_answer_count(const std::vector<std::byte> &pkt)
{
    std::size_t offset = 12;
    for(uint16_t i = 0; i < ::read_u16_be(pkt, 4); ++i)
        mdnspp::test_support::read_question(pkt, offset);
    uint16_t count = 0;
    for(; offset < pkt.size(); ++count)
        mdnspp::test_support::read_answer(pkt, offset);
    REQUIRE(offset == pkt.size());
    return count;
}

static void append_ptr_targets(const std::vector<std::byte> &pkt, std::vector<std::string> &targets)
{
    mdnspp::detail::walk_dns_frame(pkt, mdnspp::endpoint{}, [&targets](const mdnspp::mdns_record_variant &record)
    {
        if(const auto *ptr = std::get_if<mdnspp::record_ptr>(&record))
            targets.push_back(ptr->ptr_name.str());
    });
}

static std::vector<mdnspp::mdns_record_variant> make_large_ptr_known_answers(std::size_t count)
{
    std::vector<mdnspp::mdns_record_variant> records;
    records.reserve(count);
    for(std::size_t i = 0; i < count; ++i)
        records.push_back(make_ptr_record("_http._tcp.local.", "VeryLongServiceInstanceName" + std::to_string(i) +
                                                               "ExtraLongSuffixForSizePadding._http._tcp.local."));
    return records;
}

SCENARIO("build_dns_query_tc ancount matches answers per packet",
         "[dns_wire][tc][known_answer][ancount]")
{
    GIVEN("enough PTR records to fill multiple packets at max_payload=300")
    {
        auto known = make_large_ptr_known_answers(8);
        WHEN("build_dns_query_tc is called with max_payload=300")
        {
            auto packets = build_dns_query_tc("_http._tcp.local.", mdnspp::dns_type::ptr, known, 300);
            THEN("each packet's ancount matches the number of answers it actually contains")
            {
                for(const auto &pkt : packets)
                {
                    REQUIRE(packet_ancount(pkt) > 0);
                    REQUIRE(encoded_answer_count(pkt) == packet_ancount(pkt));
                }
            }

            THEN("the packets carry every known answer exactly once")
            {
                std::vector<std::string> sent;
                for(const auto &pkt : packets)
                    append_ptr_targets(pkt, sent);
                std::vector<std::string> expected;
                for(const auto &record : known)
                    expected.push_back(std::get<mdnspp::record_ptr>(record).ptr_name.str());
                std::ranges::sort(sent);
                std::ranges::sort(expected);
                REQUIRE(sent == expected);
            }
        }
    }
}

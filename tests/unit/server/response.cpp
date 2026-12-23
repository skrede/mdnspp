#include "fixture.h"

#include "support/answer_packets.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>

using namespace mdnspp;
using namespace mdnspp::detail;

using mdnspp::test_support::first_answer_packet;

namespace {

void ptr_response_sections(const std::vector<std::byte> &pkt)
{
    THEN("the DNS header has flags=0x8400 (response, authoritative)")
    {
        REQUIRE(pkt.size() >= 12);
        REQUIRE(read_u16_be(pkt, 2) == 0x8400);
    }

    THEN("ancount == 1 and arcount == 3 (PTR answer, SRV/TXT/A additionals)")
    {
        REQUIRE(pkt.size() >= 12);
        REQUIRE(read_u16_be(pkt, 6) == 1);
        REQUIRE(read_u16_be(pkt, 10) == 3);
    }

    THEN("walk_dns_frame parses a PTR record with the correct ptr_name")
    {
        REQUIRE(contains_record_where<record_ptr>(pkt, [](const record_ptr &ptr)
        {
            return ptr.ptr_name.find("MyService") != dns_name::npos;
        }));
    }
}

}

SCENARIO("build_answer_packets produces valid PTR response", "[build_answer_packets][PTR]")
{
    GIVEN("a fully populated service_info")
    {
        auto info = make_test_service();

        WHEN("build_answer_packets is called with qtype=12 (PTR)")
        {
            auto pkt = first_answer_packet(info, dns_type::ptr, service_options{});

            THEN("the packet is non-empty")
            {
                REQUIRE_FALSE(pkt.empty());
            }

            ptr_response_sections(pkt);
        }
    }
}

SCENARIO("build_answer_packets PTR response includes additional SRV and A records",
         "[build_answer_packets][PTR][additional]")
{
    GIVEN("a service_info with both IPv4 address and TXT records")
    {
        auto info = make_test_service();

        WHEN("build_answer_packets is called with qtype=12 (PTR)")
        {
            auto pkt = first_answer_packet(info, dns_type::ptr, service_options{});

            THEN("walk_dns_frame yields PTR, SRV, and A records in the packet")
            {
                REQUIRE(contains_record<record_ptr>(pkt));
                REQUIRE(contains_record<record_srv>(pkt));
                REQUIRE(contains_record<record_a>(pkt));
            }
        }
    }
}

SCENARIO("build_answer_packets produces valid A response", "[build_answer_packets][A]")
{
    GIVEN("a service_info with the IPv4 address 192.168.1.10")
    {
        auto info = make_test_service();

        WHEN("build_answer_packets is called with qtype=1 (A)")
        {
            auto pkt = first_answer_packet(info, dns_type::a, service_options{});

            THEN("walk_dns_frame parses a record_a with address_string \"192.168.1.10\"")
            {
                REQUIRE(contains_record_where<record_a>(pkt, [](const record_a &a)
                {
                    return a.address_string == "192.168.1.10";
                }));
            }
        }
    }
}

SCENARIO("build_answer_packets returns empty for A when no IPv4 address", "[build_answer_packets][A][no-ipv4]")
{
    GIVEN("a service_info without an IPv4 address")
    {
        auto info = make_test_service();
        info.addresses.clear();

        WHEN("build_answer_packets is called with qtype=1 (A)")
        {
            auto pkt = first_answer_packet(info, dns_type::a, service_options{});

            THEN("the returned vector is empty")
            {
                REQUIRE(pkt.empty());
            }
        }
    }
}

SCENARIO("build_answer_packets produces valid SRV response", "[build_answer_packets][SRV]")
{
    GIVEN("a service_info with port=8080")
    {
        auto info = make_test_service();

        WHEN("build_answer_packets is called with qtype=33 (SRV)")
        {
            auto pkt = first_answer_packet(info, dns_type::srv, service_options{});

            THEN("walk_dns_frame parses a record_srv with port 8080")
            {
                REQUIRE(contains_record_where<record_srv>(pkt, [](const record_srv &srv) { return srv.port == 8080; }));
            }
        }
    }
}

SCENARIO("build_answer_packets returns empty for unknown qtype", "[build_answer_packets][unknown]")
{
    GIVEN("a service_info")
    {
        auto info = make_test_service();

        WHEN("build_answer_packets is called with qtype=255 (ANY -- not in required set)")
        {
            // ANY is handled separately, so the case uses a type no record builder knows.
            auto pkt = first_answer_packet(info, static_cast<dns_type>(999), service_options{});

            THEN("the returned vector is empty")
            {
                REQUIRE(pkt.empty());
            }
        }
    }
}

SCENARIO("build_answer_packets produces valid TXT response", "[build_answer_packets][TXT]")
{
    GIVEN("a service_info with txt_records = [{path, /api}, {ver}]")
    {
        auto info = make_test_service();

        WHEN("build_answer_packets is called with qtype=16 (TXT)")
        {
            auto pkt = first_answer_packet(info, dns_type::txt, service_options{});

            THEN("the packet is non-empty")
            {
                REQUIRE_FALSE(pkt.empty());
            }

            THEN("walk_dns_frame parses a record_txt with at least one entry")
            {
                REQUIRE(contains_record_where<record_txt>(pkt, [](const record_txt &txt)
                {
                    return !txt.entries.empty();
                }));
            }
        }
    }
}

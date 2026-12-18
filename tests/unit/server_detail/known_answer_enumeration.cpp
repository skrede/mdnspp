#include "helpers.h"

#include "mdnspp/detail/server_known_answer.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>
#include <initializer_list>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr std::string_view enumeration = "_services._dns-sd._udp.local.";
constexpr std::string_view printer = "_printer._sub._http._tcp.local.";

suppression_mask parse_answers(std::initializer_list<answer_spec> answers, const service_info &info)
{
    std::size_t offset;
    auto pkt = build_answer_packet(answers, offset);
    return parse_known_answers(std::span(pkt), offset, info, ka_settings{});
}

answer_spec ptr_answer(std::string_view owner, uint32_t ttl, std::string_view target)
{
    return {owner, dns_type::ptr, ttl, wire_name(target)};
}

suppression_mask suppress(std::initializer_list<record_ptr> records, const service_info &info)
{
    std::vector<mdns_record_variant> variants(records.begin(), records.end());
    return suppress_from_records(variants, info, ka_settings{});
}

}

TEST_CASE("a known answer for our enumeration PTR marks the enumeration only", "[server_known_answer_enumeration]")
{
    const auto mask = parse_answers({ptr_answer(enumeration, 4500, "_http._tcp.local.")}, make_test_info());

    CHECK(mask.meta);
    CHECK_FALSE(mask.ptr);
    CHECK(mask.subtypes.empty());
}

TEST_CASE("an enumeration known answer is read case-insensitively", "[server_known_answer_enumeration]")
{
    const auto mask = parse_answers({ptr_answer("_SERVICES._DNS-SD._UDP.LOCAL.", 4500, "_HTTP._TCP.LOCAL.")},
                                    make_test_info());

    CHECK(mask.meta);
}

TEST_CASE("an enumeration known answer that is not ours marks nothing", "[server_known_answer_enumeration]")
{
    SECTION("another service type")
    {
        CHECK_FALSE(parse_answers({ptr_answer(enumeration, 4500, "_ipp._tcp.local.")}, make_test_info()).meta);
    }

    SECTION("a TTL below half of ours")
    {
        CHECK_FALSE(parse_answers({ptr_answer(enumeration, 2249, "_http._tcp.local.")}, make_test_info()).meta);
    }
}

TEST_CASE("a known answer for one of our subtype PTRs marks that label", "[server_known_answer_enumeration]")
{
    const auto mask = parse_answers({ptr_answer(printer, 4500, "MyApp._http._tcp.local.")},
                                    make_subtype_test_info());

    CHECK(mask.subtypes == std::vector<std::string>{"_printer"});
    CHECK_FALSE(mask.ptr);
    CHECK_FALSE(mask.meta);
}

TEST_CASE("a subtype known answer that is not ours marks nothing", "[server_known_answer_enumeration]")
{
    const auto info = make_subtype_test_info();

    SECTION("another instance")
    {
        CHECK(parse_answers({ptr_answer(printer, 4500, "Other._http._tcp.local.")}, info).subtypes.empty());
    }

    SECTION("a label we do not have")
    {
        const auto answer = ptr_answer("_scanner._sub._http._tcp.local.", 4500, "MyApp._http._tcp.local.");
        CHECK(parse_answers({answer}, info).subtypes.empty());
    }

    SECTION("a TTL below half of ours")
    {
        CHECK(parse_answers({ptr_answer(printer, 2249, "MyApp._http._tcp.local.")}, info).subtypes.empty());
    }
}

TEST_CASE("records of both owners mark the mask on the continuation path", "[server_known_answer_enumeration]")
{
    const auto mask = suppress({make_ptr(enumeration, "_http._tcp.local.", 4500),
                                make_ptr(printer, "MyApp._http._tcp.local.", 4500)},
                               make_subtype_test_info());

    CHECK(mask.meta);
    CHECK(mask.subtypes == std::vector<std::string>{"_printer"});
    CHECK_FALSE(mask.ptr);
}

TEST_CASE("low-TTL and foreign records of both owners mark nothing on the continuation path",
          "[server_known_answer_enumeration]")
{
    const auto mask = suppress({make_ptr(enumeration, "_http._tcp.local.", 2249),
                                make_ptr(enumeration, "_ipp._tcp.local.", 4500),
                                make_ptr(printer, "Other._http._tcp.local.", 4500)},
                               make_subtype_test_info());

    CHECK_FALSE(mask.meta);
    CHECK(mask.subtypes.empty());
}

TEST_CASE("record_matches_ours knows the enumeration and subtype owners", "[server_known_answer_enumeration]")
{
    const auto info = make_subtype_test_info();

    CHECK(record_matches_ours(make_ptr(enumeration, "_http._tcp.local."), info));
    CHECK(record_matches_ours(make_ptr(printer, "MyApp._http._tcp.local."), info));
    CHECK_FALSE(record_matches_ours(make_ptr(enumeration, "_ipp._tcp.local."), info));
    CHECK_FALSE(record_matches_ours(make_ptr(printer, "Other._http._tcp.local."), info));
    CHECK_FALSE(record_matches_ours(make_ptr("_scanner._sub._http._tcp.local.", "MyApp._http._tcp.local."), info));
}

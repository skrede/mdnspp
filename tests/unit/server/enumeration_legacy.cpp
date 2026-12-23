#include "nsec_wire.h"
#include "enumeration_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

endpoint legacy_peer()
{
    return endpoint{"10.0.0.1", 40000};
}

std::vector<std::byte> legacy_reply(server_fixture &f, std::string_view name)
{
    live(f);
    f.inject(legacy_peer(), build_dns_query(name, dns_type::ptr));
    const auto replies = responses_to(f, legacy_peer());
    REQUIRE(replies.size() == 1);
    return replies.front();
}

void check_question_echoed(const std::vector<std::byte> &packet, std::string_view name)
{
    REQUIRE(read_u16_be(packet, 4) == 1);
    const auto qname = mdnspp::detail::read_dns_name(std::span<const std::byte>(packet), 12);
    REQUIRE(qname.has_value());
    CHECK(dns_name{*qname} == dns_name{name});
}

void check_records_unflushed_and_capped(const std::vector<std::byte> &packet)
{
    const std::span<const std::byte> data(packet);
    std::size_t offset = 12;
    REQUIRE(skip_questions(packet, offset));
    const uint32_t total = uint32_t{ancount_of(packet)} + nscount_of(packet) + arcount_of(packet);
    REQUIRE(total >= 1);
    for(uint32_t i = 0; i < total; ++i)
    {
        REQUIRE(skip_dns_name(data, offset));
        CHECK((read_u16_be(packet, offset + 2) & 0x8000) == 0);
        CHECK(mdnspp::detail::read_u32_be(packet.data() + offset + 4) == 10);
        offset += std::size_t{10} + read_u16_be(packet, offset + 8);
    }
}

}

TEST_CASE("a legacy enumeration query gets a reply echoing the question", "[server_enumeration_legacy]")
{
    server_fixture f{make_test_info()};

    const auto reply = legacy_reply(f, enumeration_name);

    check_question_echoed(reply, enumeration_name);
    CHECK(answers_owner(reply, enumeration_name));
    check_records_unflushed_and_capped(reply);
}

TEST_CASE("a legacy subtype query gets a reply echoing the question", "[server_enumeration_legacy]")
{
    server_fixture f{with_subtypes({"_printer"})};

    const auto reply = legacy_reply(f, printer_name);

    check_question_echoed(reply, printer_name);
    CHECK(answers_owner(reply, printer_name));
    check_records_unflushed_and_capped(reply);
}

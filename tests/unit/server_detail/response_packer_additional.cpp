#include "packer_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <vector>
#include <cstddef>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

const response_header_options plain{};

server_record txt_record(std::string_view owner, std::size_t total_bytes)
{
    return sized_record(owner, dns_type::txt, total_bytes);
}

packed_response burst(const std::vector<server_record> &answers, const std::vector<server_record> &additionals)
{
    return pack_burst(answers, additionals, plain);
}

}

TEST_CASE("pack_burst drops an additional that fits no packet and opens no packet for it",
          "[server_response_packer_additional]")
{
    auto packed = burst({txt_record("a.local.", 300)}, {txt_record("b.local.", 1500)});

    REQUIRE(packed.packets.size() == 1);
    CHECK(arcount_of(packed.packets[0]) == 0);
    CHECK(packed.packets[0].size() == 12 + 300);
}

TEST_CASE("pack_burst opens one packet for additionals when there are no answers",
          "[server_response_packer_additional]")
{
    auto packed = burst({}, {txt_record("b.local.", 300), txt_record("c.local.", 300)});

    REQUIRE(packed.packets.size() == 1);
    CHECK(ancount_of(packed.packets[0]) == 0);
    CHECK(arcount_of(packed.packets[0]) == 2);
}

TEST_CASE("pack_burst builds no packet when the only additional fits no packet", "[server_response_packer_additional]")
{
    auto packed = burst({}, {txt_record("b.local.", 1500)});

    CHECK(packed.packets.empty());
    CHECK(packed.oversize == 0);
}

TEST_CASE("pack_burst puts an additional whole into the first packet that has room",
          "[server_response_packer_additional]")
{
    auto first = burst({txt_record("a.local.", 1000), txt_record("c.local.", 1000)}, {txt_record("d.local.", 300)});
    auto later = burst({txt_record("a.local.", 1400), txt_record("c.local.", 1000)}, {txt_record("d.local.", 300)});

    REQUIRE(first.packets.size() == 2);
    CHECK(arcount_of(first.packets[0]) == 1);
    CHECK(arcount_of(first.packets[1]) == 0);
    REQUIRE(later.packets.size() == 2);
    CHECK(arcount_of(later.packets[0]) == 0);
    CHECK(arcount_of(later.packets[1]) == 1);
}

TEST_CASE("pack_burst never splits an additional record set", "[server_response_packer_additional]")
{
    auto packed = burst({txt_record("a.local.", 800)}, {txt_record("b.local.", 400), txt_record("b.local.", 400)});

    REQUIRE(packed.packets.size() == 1);
    CHECK(arcount_of(packed.packets[0]) == 0);
}

TEST_CASE("pack_burst sizes a packet as 12 plus the echoed question plus every record",
          "[server_response_packer_additional]")
{
    auto questions = question_bytes(20);
    response_header_options hdr;
    hdr.questions = std::span<const std::byte>(questions);
    hdr.qdcount = 1;

    const std::vector<server_record> answers{txt_record("a.local.", 300), txt_record("b.local.", 400)};
    const std::vector<server_record> additionals{txt_record("c.local.", 200)};

    auto packed = pack_burst(answers, additionals, hdr);

    REQUIRE(packed.packets.size() == 1);
    CHECK(packed.packets[0].size() == 12 + 20 + 300 + 400 + 200);
}

TEST_CASE("pack_burst counts only the records it wrote", "[server_response_packer_additional]")
{
    server_record unwritable{{}, dns_type::txt, std::vector<std::byte>(10), 120, false};

    auto packed = burst({txt_record("a.local.", 100), unwritable}, {});

    REQUIRE(packed.packets.size() == 1);
    CHECK(ancount_of(packed.packets[0]) == 1);
    CHECK(packed.packets[0].size() == 12 + 100);
}

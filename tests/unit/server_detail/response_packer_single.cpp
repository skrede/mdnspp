#include "packer_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <vector>
#include <cstddef>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr uint16_t truncated = 0x0200;

const response_header_options plain{};

server_record txt_record(std::string_view owner, std::size_t total_bytes)
{
    return sized_record(owner, dns_type::txt, total_bytes);
}

packed_response single(const std::vector<server_record> &answers, const std::vector<server_record> &additionals = {},
                       const response_header_options &hdr = plain)
{
    return pack_single(answers, additionals, hdr);
}

response_header_options legacy_header(const std::vector<std::byte> &questions)
{
    response_header_options hdr;
    hdr.id = 0x1234;
    hdr.questions = std::span<const std::byte>(questions);
    hdr.qdcount = 1;
    return hdr;
}

}

TEST_CASE("pack_single builds one packet that echoes the ID and the question", "[server_response_packer_single]")
{
    auto questions = question_bytes(20);

    auto packed = single({txt_record("a.local.", 300)}, {}, legacy_header(questions));

    REQUIRE(packed.packets.size() == 1);
    const auto &packet = packed.packets[0];
    CHECK(read_u16_be(packet.data()) == 0x1234);
    CHECK(read_u16_be(packet.data() + 4) == 1);
    CHECK(std::equal(questions.begin(), questions.end(), packet.begin() + 12));
    CHECK(packet.size() == 12 + 20 + 300);
}

TEST_CASE("pack_single counts the echoed question in the 1452 byte budget", "[server_response_packer_single]")
{
    auto questions = question_bytes(100);
    auto hdr = legacy_header(questions);

    auto fits = single({txt_record("a.local.", 700), txt_record("b.local.", 640)}, {}, hdr);
    auto over = single({txt_record("a.local.", 700), txt_record("b.local.", 641)}, {}, hdr);

    REQUIRE(fits.packets.size() == 1);
    CHECK(fits.packets[0].size() == 1452);
    CHECK((flags_of(fits.packets[0]) & truncated) == 0);
    REQUIRE(over.packets.size() == 1);
    CHECK((flags_of(over.packets[0]) & truncated) != 0);
}

TEST_CASE("pack_single sets TC exactly when a record set was left out", "[server_response_packer_single]")
{
    auto whole = single({txt_record("a.local.", 300)}, {txt_record("b.local.", 300)});
    auto no_answer = single({txt_record("a.local.", 1000), txt_record("b.local.", 1000)});
    auto no_additional = single({txt_record("a.local.", 1000)}, {txt_record("b.local.", 1000)});

    CHECK(flags_of(whole.packets[0]) == 0x8400);
    CHECK(flags_of(no_answer.packets[0]) == 0x8600);
    CHECK(flags_of(no_additional.packets[0]) == 0x8600);
    CHECK(arcount_of(no_additional.packets[0]) == 0);
}

TEST_CASE("pack_single takes a first record set above 1452 bytes up to the ceiling", "[server_response_packer_single]")
{
    auto alone = single({txt_record("a.local.", 3000)});
    auto followed = single({txt_record("a.local.", 3000), txt_record("b.local.", 100)});

    REQUIRE(alone.packets.size() == 1);
    CHECK(alone.packets[0].size() == 12 + 3000);
    CHECK(flags_of(alone.packets[0]) == 0x8400);
    CHECK(flags_of(followed.packets[0]) == 0x8600);
    CHECK(ancount_of(followed.packets[0]) == 1);
}

TEST_CASE("pack_single stops at the first answer set that does not fit", "[server_response_packer_single]")
{
    auto packed = single({txt_record("a.local.", 1000), txt_record("b.local.", 1000), txt_record("c.local.", 100)});

    REQUIRE(packed.packets.size() == 1);
    CHECK(ancount_of(packed.packets[0]) == 1);
}

TEST_CASE("pack_single reports a record that cannot fit under the ceiling", "[server_response_packer_single]")
{
    auto only = single({txt_record("a.local.", 9000)});
    auto after = single({txt_record("a.local.", 100), txt_record("b.local.", 9000)});

    CHECK(only.packets.empty());
    CHECK(only.oversize == 1);
    REQUIRE(after.packets.size() == 1);
    CHECK(after.oversize == 1);
    CHECK(flags_of(after.packets[0]) == 0x8600);
}

TEST_CASE("pack_single applies the TTL cap and no cache-flush to every record", "[server_response_packer_single]")
{
    response_header_options hdr;
    hdr.cache_flush = false;
    hdr.ttl_cap = 10;

    auto packed = single({txt_record("a.local.", 100)}, {txt_record("b.local.", 100)}, hdr);

    REQUIRE(packed.packets.size() == 1);
    for(const auto &rr : collect_rrs(packed.packets[0]))
    {
        CHECK((rr.rclass & 0x8000) == 0);
        CHECK(rr.ttl == 10);
    }
}

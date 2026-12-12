#include "packer_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <cstddef>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

constexpr std::size_t target = 1452;
constexpr std::size_t ceiling = 8952;

const response_header_options plain{};

packed_response burst(const std::vector<server_record> &answers, const std::vector<server_record> &additionals = {})
{
    return pack_burst(answers, additionals, plain);
}

server_record txt_record(std::string_view owner, std::size_t total_bytes)
{
    return sized_record(owner, dns_type::txt, total_bytes);
}

std::vector<std::string> owners_in_order(const packed_response &packed)
{
    std::vector<std::string> owners;
    for(const auto &packet : packed.packets)
    {
        for(const auto &rr : collect_rrs(packet))
            owners.push_back(rr.name);
    }
    return owners;
}

}

TEST_CASE("pack_burst builds no packet from no records", "[server_response_packer]")
{
    auto packed = burst({});

    CHECK(packed.packets.empty());
    CHECK(packed.oversize == 0);
}

TEST_CASE("pack_burst fills a packet to 1452 bytes and opens another at 1453", "[server_response_packer]")
{
    auto exact = burst({txt_record("a.local.", 700), txt_record("b.local.", 740)});
    auto over = burst({txt_record("a.local.", 700), txt_record("b.local.", 741)});

    REQUIRE(exact.packets.size() == 1);
    CHECK(exact.packets[0].size() == target);
    CHECK(over.packets.size() == 2);
}

TEST_CASE("pack_burst sends a record whose packet is exactly 8952 bytes alone", "[server_response_packer]")
{
    auto packed = burst({txt_record("a.local.", 8940), txt_record("b.local.", 100)});

    REQUIRE(packed.packets.size() == 2);
    CHECK(packed.packets[0].size() == ceiling);
    CHECK(ancount_of(packed.packets[1]) == 1);
    CHECK(packed.oversize == 0);
}

TEST_CASE("pack_burst omits a record one byte above the ceiling and sends the rest", "[server_response_packer]")
{
    auto packed = burst({txt_record("a.local.", 8941), txt_record("b.local.", 100)});

    REQUIRE(packed.packets.size() == 1);
    CHECK(packed.packets[0].size() == 12 + 100);
    CHECK(packed.oversize == 1);
}

TEST_CASE("pack_burst puts two record sets that exactly fill 1452 bytes in one packet", "[server_response_packer]")
{
    std::vector<server_record> records{txt_record("a.local.", 700), txt_record("b.local.", 370),
                                       txt_record("b.local.", 370)};

    auto packed = burst(records);

    REQUIRE(packed.packets.size() == 1);
    CHECK(packed.packets[0].size() == target);
}

TEST_CASE("pack_burst moves a unique record set that crosses the limit by one byte whole to the next packet",
          "[server_response_packer]")
{
    std::vector<server_record> records{txt_record("a.local.", 700), txt_record("b.local.", 370),
                                       txt_record("b.local.", 371)};

    auto packed = burst(records);

    REQUIRE(packed.packets.size() == 2);
    CHECK(ancount_of(packed.packets[0]) == 1);
    CHECK(ancount_of(packed.packets[1]) == 2);
}

TEST_CASE("pack_burst spreads a unique record set larger than a packet and flags every member",
          "[server_response_packer]")
{
    auto records = address_set("h.local.", 120);
    records.push_back(txt_record("z.local.", 100));

    auto packed = burst(records);

    REQUIRE(packed.packets.size() == 2);
    CHECK(ancount_of(packed.packets[0]) + ancount_of(packed.packets[1]) == 121);
    for(const auto &packet : packed.packets)
    {
        CHECK(packet.size() <= target);
        for(const auto &rr : collect_rrs(packet))
            CHECK((rr.rclass & 0x8000) != 0);
    }
}

TEST_CASE("pack_burst keeps the input order of answer sets across packets", "[server_response_packer]")
{
    auto records = address_set("h.local.", 120);
    records.insert(records.begin(), txt_record("a.local.", 100));
    records.push_back(txt_record("z.local.", 1400));

    auto owners = owners_in_order(burst(records));

    REQUIRE(owners.size() == 122);
    CHECK(owners.front() == "a.local.");
    CHECK(owners[1] == "h.local.");
    CHECK(owners[120] == "h.local.");
    CHECK(owners.back() == "z.local.");
}

TEST_CASE("pack_burst never sets TC on a burst", "[server_response_packer]")
{
    auto packed = burst({txt_record("a.local.", 1000), txt_record("b.local.", 1000), txt_record("c.local.", 3000)});

    REQUIRE(packed.packets.size() == 3);
    for(const auto &packet : packed.packets)
        CHECK(flags_of(packet) == 0x8400);
}

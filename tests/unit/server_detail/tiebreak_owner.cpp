#include "support/wire_bytes.h"

#include "mdnspp/service_info.h"

#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/server_authority.h"
#include "mdnspp/detail/server_conflicts.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>

using namespace mdnspp::detail;
namespace ts = mdnspp::test_support;

namespace {

const std::vector<std::byte> owner_pointer = ts::bytes({0xC0, 12});

mdnspp::service_info probe_info()
{
    mdnspp::service_info info;
    info.service_name = "Shared._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "host-a.local.";
    info.port = 8080;
    info.addresses = {mdnspp::make_ip_address("192.168.1.1")};
    return info;
}

std::vector<std::byte> question(std::string_view name)
{
    auto packet = ts::encode_name(name);
    ts::push_u16_be(packet, to_underlying(mdnspp::dns_type::any));
    ts::push_u16_be(packet, 0x0001);
    return packet;
}

std::vector<std::byte> authority_rr(std::vector<std::byte> owner, mdnspp::dns_type type, uint16_t rdlen,
                                    const std::vector<std::byte> &rdata)
{
    ts::push_u16_be(owner, to_underlying(type));
    ts::push_u16_be(owner, 0x0001);
    ts::push_u32_be(owner, 120);
    ts::push_u16_be(owner, rdlen);
    owner.insert(owner.end(), rdata.begin(), rdata.end());
    return owner;
}

std::vector<std::byte> probe_packet(const std::vector<std::byte> &questions, uint16_t qdcount,
                                    const std::vector<std::byte> &record)
{
    std::vector<std::byte> packet;
    for(uint16_t field : {uint16_t{0}, uint16_t{0}, qdcount, uint16_t{0}, uint16_t{1}, uint16_t{0}})
        ts::push_u16_be(packet, field);
    packet.insert(packet.end(), questions.begin(), questions.end());
    packet.insert(packet.end(), record.begin(), record.end());
    return packet;
}

std::vector<std::byte> srv_overrunning_its_rdata()
{
    auto rdata = ts::bytes({0, 0, 0, 0, 0x1F, 0x90, 3, 'a', 'b'});
    auto record = authority_rr(ts::encode_name("a.local."), mdnspp::dns_type::srv, 9, rdata);
    auto next_record = ts::bytes({'c', 0});
    record.insert(record.end(), next_record.begin(), next_record.end());
    return probe_packet({}, 0, record);
}

std::vector<std::byte> ptr_overrunning_its_rdata()
{
    auto record = authority_rr(ts::encode_name("a.local."), mdnspp::dns_type::ptr, 1, ts::bytes({3}));
    auto next_record = ts::bytes({'a', 'b', 'c', 0});
    record.insert(record.end(), next_record.begin(), next_record.end());
    return probe_packet({}, 0, record);
}

}

TEST_CASE("extract_authority_records reads the owner name of every record of a probe", "[tiebreak]")
{
    auto info = probe_info();
    auto probe = build_probe_query(info);

    auto theirs = extract_authority_records(std::span<const std::byte>(probe));

    REQUIRE(theirs.size() == 3);
    for(const auto &rec : theirs)
    {
        bool address = rec.record.rtype == to_underlying(mdnspp::dns_type::a);
        CHECK(rec.owner == (address ? info.hostname : info.service_name));
    }
}

TEST_CASE("extract_authority_records decodes an owner name written as a pointer to the question", "[tiebreak]")
{
    auto record = authority_rr(owner_pointer, mdnspp::dns_type::txt, 1, ts::bytes({0}));
    auto packet = probe_packet(question("Shared._http._tcp.local."), 1, record);

    auto theirs = extract_authority_records(std::span<const std::byte>(packet));

    REQUIRE(theirs.size() == 1);
    CHECK(theirs[0].owner == "Shared._http._tcp.local.");
}

TEST_CASE("extract_authority_records rejects an SRV target that runs past its rdata", "[tiebreak]")
{
    auto packet = srv_overrunning_its_rdata();

    CHECK(extract_authority_records(std::span<const std::byte>(packet)).empty());
}

TEST_CASE("extract_authority_records rejects a PTR name that runs past its rdata", "[tiebreak]")
{
    auto packet = ptr_overrunning_its_rdata();

    CHECK(extract_authority_records(std::span<const std::byte>(packet)).empty());
}

TEST_CASE("extract_authority_records follows a PTR name pointer to an earlier name", "[tiebreak]")
{
    auto record = authority_rr(ts::encode_name("a.local."), mdnspp::dns_type::ptr, 2, owner_pointer);
    auto packet = probe_packet(question("Shared._http._tcp.local."), 1, record);

    auto theirs = extract_authority_records(std::span<const std::byte>(packet));

    REQUIRE(theirs.size() == 1);
    CHECK(theirs[0].record.rdata == ts::encode_name("Shared._http._tcp.local."));
}

TEST_CASE("a probe whose SRV runs past its rdata is a conflict", "[tiebreak]")
{
    auto packet = srv_overrunning_its_rdata();

    CHECK(tiebreak(std::span<const std::byte>(packet), probe_info()).verdict == probe_verdict::conflict);
}

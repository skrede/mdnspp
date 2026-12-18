#include "mdnspp/parse.h"
#include "mdnspp/records.h"
#include "mdnspp/resolved_service.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <string>
#include <vector>
#include <cstddef>

namespace {

using namespace mdnspp;

const char *const type = "_http._tcp.local";
const char *const alpha = "Alpha._http._tcp.local";

std::vector<mdns_record_variant> hand_built_without_ttl()
{
    record_ptr ptr;
    ptr.name = dns_name{type};
    ptr.ptr_name = dns_name{alpha};
    record_srv srv;
    srv.name = dns_name{alpha};
    srv.port = 80;
    srv.srv_name = dns_name{"host.local"};
    record_txt txt;
    txt.name = dns_name{alpha};
    txt.entries = {{"path", "/"}};
    record_a a;
    a.name = dns_name{"host.local"};
    a.address_string = "192.0.2.10";
    return {ptr, srv, txt, a};
}

}

TEST_CASE("record types default to the recommended multicast TTLs", "[resolver_default_ttl]")
{
    CHECK(record_ptr{}.ttl == 4500);
    CHECK(record_txt{}.ttl == 4500);
    CHECK(record_srv{}.ttl == 120);
    CHECK(record_a{}.ttl == 120);
    CHECK(record_aaaa{}.ttl == 120);
}

TEST_CASE("hand-built records without a TTL resolve through aggregate", "[resolver_default_ttl]")
{
    auto result = aggregate(hand_built_without_ttl());

    REQUIRE(result.size() == 1);
    CHECK(result[0].instance_name == alpha);
    CHECK(result[0].hostname == "host.local");
    CHECK(result[0].port == 80);
    CHECK(result[0].ipv4_addresses == std::vector<std::string>{"192.0.2.10"});
    CHECK(result[0].wire_ttl == 120);
}

TEST_CASE("an explicit TTL of zero is still a goodbye", "[resolver_default_ttl]")
{
    auto records = hand_built_without_ttl();
    std::get<record_ptr>(records[0]).ttl = 0;

    CHECK(aggregate(records).empty());
}

TEST_CASE("a parsed record keeps its wire TTL of zero", "[resolver_default_ttl]")
{
    const std::vector<std::byte> buffer{std::byte{4}, std::byte{'h'}, std::byte{'o'}, std::byte{'s'},
                                        std::byte{'t'}, std::byte{0}, std::byte{127}, std::byte{0},
                                        std::byte{0}, std::byte{1}};
    record_metadata meta;
    meta.rtype = dns_type::a;
    meta.record_offset = 6;
    meta.record_length = 4;

    auto parsed = parse::a(std::span<const std::byte>(buffer), meta);

    REQUIRE(parsed.has_value());
    CHECK(std::get<record_a>(*parsed).ttl == 0);
}

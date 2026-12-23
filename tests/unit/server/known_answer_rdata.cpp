#include "fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

const std::string_view type_name = "_http._tcp.local.";
const std::string_view instance_name = "MyService._http._tcp.local.";
const std::string_view host_name = "myhost.local.";

void add_record(std::vector<std::byte> &records, std::string_view owner, dns_type type,
                const std::vector<std::byte> &rdata)
{
    append_dns_rr(records, encode_dns_name(owner).value(), type, 4500, rdata);
}

std::vector<std::byte> query_with(std::string_view qname, dns_type qtype, uint16_t answers,
                                  const std::vector<std::byte> &records)
{
    std::vector<std::byte> packet;
    for(uint16_t field : {uint16_t{0}, uint16_t{0}, uint16_t{1}, answers, uint16_t{0}, uint16_t{0}})
        push_u16_be(packet, field);
    auto name = encode_dns_name(qname).value();
    packet.insert(packet.end(), name.begin(), name.end());
    push_u16_be(packet, to_underlying(qtype));
    push_u16_be(packet, 0x0001);
    packet.insert(packet.end(), records.begin(), records.end());
    return packet;
}

std::vector<std::byte> srv_rdata_without_target()
{
    std::vector<std::byte> rdata;
    push_u16_be(rdata, 0);
    push_u16_be(rdata, 0);
    push_u16_be(rdata, 8080);
    return rdata;
}

std::vector<std::byte> empty_ptr_then_instance_record()
{
    std::vector<std::byte> records;
    add_record(records, type_name, dns_type::ptr, {});
    add_record(records, instance_name, dns_type::txt, {std::byte{0}});
    return query_with(type_name, dns_type::ptr, 2, records);
}

std::vector<std::byte> bare_srv_then_host_record()
{
    std::vector<std::byte> records;
    add_record(records, instance_name, dns_type::srv, srv_rdata_without_target());
    add_record(records, host_name, dns_type::a, *encode_ipv4("192.168.1.10"));
    return query_with(instance_name, dns_type::srv, 2, records);
}

std::vector<std::byte> named_ptr_known_answer()
{
    std::vector<std::byte> records;
    add_record(records, type_name, dns_type::ptr, encode_dns_name(instance_name).value());
    return query_with(type_name, dns_type::ptr, 1, records);
}

template <typename Record>
bool answered(std::vector<std::byte> query)
{
    server_fixture f;
    f.go_live();
    f.clear_sent();
    f.inject(endpoint{"192.168.1.50", 5353}, std::move(query));
    f.server.delay_timer().fire();
    for(const auto &packet : f.sent())
    {
        if(contains_record<Record>(packet.data))
            return true;
    }
    return false;
}

}

TEST_CASE("a PTR known answer with empty rdata does not suppress the PTR answer", "[known-answer-suppression]")
{
    CHECK(answered<record_ptr>(empty_ptr_then_instance_record()));
}

TEST_CASE("an SRV known answer without a target does not suppress the SRV answer", "[known-answer-suppression]")
{
    CHECK(answered<record_srv>(bare_srv_then_host_record()));
}

TEST_CASE("a PTR known answer naming the instance inside its rdata still suppresses", "[known-answer-suppression]")
{
    CHECK_FALSE(answered<record_ptr>(named_ptr_known_answer()));
}

#ifndef HPP_GUARD_MDNSPP_SERVER_ENUMERATION_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_ENUMERATION_HELPERS_H

#include "fixture.h"
#include "protocol_helpers.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <algorithm>
#include <string_view>
#include <initializer_list>

inline constexpr std::string_view enumeration_name = "_services._dns-sd._udp.local.";
inline constexpr std::string_view printer_name = "_printer._sub._http._tcp.local.";
inline constexpr std::string_view scanner_name = "_scanner._sub._http._tcp.local.";

inline mdnspp::endpoint asker()
{
    return mdnspp::endpoint{"192.168.1.50", 5353};
}

inline mdnspp::service_info with_subtypes(std::vector<std::string> labels)
{
    mdnspp::service_info info = make_test_info();
    info.subtypes = std::move(labels);
    return info;
}

inline server_fixture &live(server_fixture &f)
{
    f.go_live();
    f.clear_sent();
    return f;
}

inline std::vector<std::vector<std::byte>> responses_to(server_fixture &f, const mdnspp::endpoint &dest)
{
    std::vector<std::vector<std::byte>> found;
    for(const auto &sp : f.sent())
    {
        if(sp.dest == dest && sp.data.size() >= 12 && (flags_of(sp.data) & 0x8400) == 0x8400)
            found.push_back(sp.data);
    }
    return found;
}

inline std::vector<mdnspp::record_ptr> answered_ptrs(const std::vector<std::byte> &packet)
{
    std::vector<mdnspp::record_ptr> found;
    const auto records = parse_response(packet);
    for(std::size_t i = 0; i < ancount_of(packet) && i < records.size(); ++i)
    {
        if(const auto *ptr = std::get_if<mdnspp::record_ptr>(&records[i]))
            found.push_back(*ptr);
    }
    return found;
}

inline bool answers_owner(const std::vector<std::byte> &packet, std::string_view owner)
{
    const auto ptrs = answered_ptrs(packet);
    return std::ranges::any_of(ptrs,
                               [&](const mdnspp::record_ptr &ptr) { return ptr.name == mdnspp::dns_name{owner}; });
}

template <typename Record>
std::size_t additional_count(const std::vector<std::byte> &packet)
{
    const auto records = parse_response(packet);
    std::size_t count = 0;
    for(std::size_t i = std::size_t{ancount_of(packet)} + nscount_of(packet); i < records.size(); ++i)
        count += std::holds_alternative<Record>(records[i]) ? 1u : 0u;
    return count;
}

struct ptr_answer
{
    std::string_view owner;
    uint32_t ttl;
    std::string_view target;
};

inline void append_ptr_answer(std::vector<std::byte> &packet, const ptr_answer &answer)
{
    mdnspp::detail::append_dns_rr(packet, mdnspp::detail::encode_dns_name(answer.owner).value(), dns_type::ptr,
                                  answer.ttl, mdnspp::detail::encode_dns_name(answer.target).value(), false);
}

inline void push_header_fields(std::vector<std::byte> &packet, uint16_t flags, std::size_t questions, std::size_t answers)
{
    for(uint16_t field : {uint16_t{0}, flags, static_cast<uint16_t>(questions), static_cast<uint16_t>(answers),
                          uint16_t{0}, uint16_t{0}})
        mdnspp::detail::push_u16_be(packet, field);
}

inline std::vector<std::byte> ptr_query(std::initializer_list<std::string_view> questions,
                                 std::initializer_list<ptr_answer> answers)
{
    std::vector<std::byte> packet;
    push_header_fields(packet, 0, questions.size(), answers.size());
    for(std::string_view question : questions)
    {
        const auto name = mdnspp::detail::encode_dns_name(question).value();
        packet.insert(packet.end(), name.begin(), name.end());
        mdnspp::detail::push_u16_be(packet, mdnspp::detail::to_underlying(dns_type::ptr));
        mdnspp::detail::push_u16_be(packet, 0x0001);
    }
    for(const auto &answer : answers)
        append_ptr_answer(packet, answer);
    return packet;
}

inline std::vector<std::byte> peer_response(const ptr_answer &answer)
{
    std::vector<std::byte> packet;
    push_header_fields(packet, 0x8400, 0, 1);
    append_ptr_answer(packet, answer);
    return packet;
}

inline mdnspp::record_ptr known_ptr(std::string_view owner, uint32_t ttl, std::string_view target)
{
    mdnspp::record_ptr ptr;
    ptr.name = owner;
    ptr.ptr_name = target;
    ptr.ttl = ttl;
    ptr.rclass = mdnspp::dns_class::in;
    return ptr;
}

#endif

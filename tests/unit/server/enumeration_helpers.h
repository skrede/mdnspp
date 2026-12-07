#ifndef HPP_GUARD_MDNSPP_SERVER_ENUMERATION_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_ENUMERATION_HELPERS_H

#include "fixture.h"
#include "protocol_helpers.h"

#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <variant>
#include <algorithm>
#include <string_view>

inline constexpr std::string_view enumeration_name = "_services._dns-sd._udp.local.";
inline constexpr std::string_view printer_name = "_printer._sub._http._tcp.local.";
inline constexpr std::string_view scanner_name = "_scanner._sub._http._tcp.local.";

inline endpoint asker()
{
    return endpoint{"192.168.1.50", 5353};
}

inline service_info with_subtypes(std::vector<std::string> labels)
{
    service_info info = make_test_info();
    info.subtypes = std::move(labels);
    return info;
}

inline server_fixture &live(server_fixture &f)
{
    f.go_live();
    f.clear_sent();
    return f;
}

inline std::vector<std::vector<std::byte>> responses_to(server_fixture &f, const endpoint &dest)
{
    std::vector<std::vector<std::byte>> found;
    for(const auto &sp : f.sent())
    {
        if(sp.dest == dest && sp.data.size() >= 12 && (flags_of(sp.data) & 0x8400) == 0x8400)
            found.push_back(sp.data);
    }
    return found;
}

inline std::vector<record_ptr> answered_ptrs(const std::vector<std::byte> &packet)
{
    std::vector<record_ptr> found;
    const auto records = parse_response(packet);
    for(std::size_t i = 0; i < ancount_of(packet) && i < records.size(); ++i)
    {
        if(const auto *ptr = std::get_if<record_ptr>(&records[i]))
            found.push_back(*ptr);
    }
    return found;
}

inline bool answers_owner(const std::vector<std::byte> &packet, std::string_view owner)
{
    const auto ptrs = answered_ptrs(packet);
    return std::ranges::any_of(ptrs, [&](const record_ptr &ptr) { return ptr.name == dns_name{owner}; });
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

#endif

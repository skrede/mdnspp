#ifndef HPP_GUARD_MDNSPP_SERVER_IDENTITY_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_IDENTITY_HELPERS_H

#include "probing_fixture.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <algorithm>
#include <string_view>

struct wire_rr
{
    dns_type type;
    std::string name;
    std::string target;
    uint32_t ttl;
};

template <typename Record>
std::string target_of(const Record &)
{
    return {};
}

inline std::string target_of(const mdnspp::record_ptr &ptr)
{
    return ptr.ptr_name.str();
}

inline std::vector<wire_rr> wire_records(const mdnspp::testing::sent_packet &packet)
{
    std::vector<wire_rr> records;
    for(const auto &rv : parse_response(packet.data))
    {
        std::visit([&](const auto &r)
        {
            records.push_back(wire_rr{r.rtype, r.name.str(), target_of(r), r.ttl});
        }, rv);
    }
    return records;
}

inline bool is_withdrawal(const mdnspp::testing::sent_packet &packet)
{
    const auto records = wire_records(packet);
    return flags_of(packet) == 0x8400 && !records.empty()
           && std::ranges::all_of(records, [](const wire_rr &rr) { return rr.ttl == 0; });
}

inline bool has_rr(const mdnspp::testing::sent_packet &packet, dns_type type, std::string_view name)
{
    const auto records = wire_records(packet);
    return std::ranges::any_of(records, [&](const wire_rr &rr) { return rr.type == type && rr.name == name; });
}

inline bool has_rr_for(const mdnspp::testing::sent_packet &packet, dns_type type, std::string_view name,
                       std::string_view target)
{
    const auto records = wire_records(packet);
    return std::ranges::any_of(records, [&](const wire_rr &rr)
    {
        return rr.type == type && rr.name == name && rr.target == target;
    });
}

inline bool names_anything_with(const mdnspp::testing::sent_packet &packet, std::string_view part)
{
    const auto records = wire_records(packet);
    return std::ranges::any_of(records, [&](const wire_rr &rr)
    {
        return rr.name.find(part) != std::string::npos || rr.target.find(part) != std::string::npos;
    });
}

inline bool is_probe_for(const mdnspp::testing::sent_packet &packet, std::string_view label)
{
    const auto *first = reinterpret_cast<const char *>(packet.data.data());
    const bool mentions = std::string_view{first, packet.data.size()}.find(label) != std::string_view::npos;
    return flags_of(packet) == 0x0000 && mentions;
}

inline bool any_probe(const std::vector<mdnspp::testing::sent_packet> &packets)
{
    return std::ranges::any_of(packets,
                               [](const mdnspp::testing::sent_packet &packet) { return flags_of(packet) == 0x0000; });
}

inline bool any_address_record(const std::vector<mdnspp::testing::sent_packet> &packets)
{
    return std::ranges::any_of(packets, [](const mdnspp::testing::sent_packet &packet)
    {
        return has_rr(packet, dns_type::a, "myhost.local.") || has_rr(packet, dns_type::aaaa, "myhost.local.");
    });
}

inline std::size_t withdrawal_count(const std::vector<mdnspp::testing::sent_packet> &packets)
{
    return static_cast<std::size_t>(std::ranges::count_if(packets, is_withdrawal));
}

inline mdnspp::service_info renamed_info()
{
    mdnspp::service_info info = make_test_info();
    info.service_name = "Renamed._http._tcp.local.";
    return info;
}

#endif

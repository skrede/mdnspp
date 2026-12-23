#ifndef HPP_GUARD_MDNSPP_SERVER_PROTOCOL_HELPERS_H
#define HPP_GUARD_MDNSPP_SERVER_PROTOCOL_HELPERS_H

#include "helpers.h"

#include "mdnspp/detail/dns_query.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <algorithm>
#include <string_view>

inline mdnspp::service_info make_large_txt_service(std::size_t txt_bytes)
{
    mdnspp::service_info info = make_test_info();
    info.txt_records.clear();
    constexpr std::size_t entry_bytes = 255;
    for(std::size_t i = 0; i * entry_bytes < txt_bytes; ++i)
        info.txt_records.push_back(mdnspp::service_txt{"k" + std::to_string(i), std::string(250, 'x')});
    return info;
}

inline mdnspp::service_info make_txt_entries_service(std::size_t entries, std::size_t value_bytes)
{
    mdnspp::service_info info = make_test_info();
    info.txt_records.clear();
    for(std::size_t i = 0; i < entries; ++i)
        info.txt_records.push_back(mdnspp::service_txt{"k" + std::to_string(i), std::string(value_bytes, 'v')});
    return info;
}

// A full value gives back 8 bytes for the next entry's key and length byte, so the size never overshoots the target.
inline mdnspp::service_info make_probe_sized_service(std::size_t target)
{
    mdnspp::service_info info = make_test_info();
    info.txt_records = {mdnspp::service_txt{"k0", std::string{}}};
    for(std::size_t size = mdnspp::detail::probe_payload_size(info); size < target;
        size = mdnspp::detail::probe_payload_size(info))
    {
        mdnspp::service_txt &last = info.txt_records.back();
        const std::size_t room = 254 - last.key.size() - last.value->size();
        if(room == 0)
        {
            last.value->resize(last.value->size() - 8);
            info.txt_records.push_back(
                mdnspp::service_txt{"k" + std::to_string(info.txt_records.size()), std::string{}});
        }
        else
            last.value->append(std::min(room, target - size), 'v');
    }
    return info;
}

inline mdnspp::service_info make_dual_stack_service()
{
    mdnspp::service_info info = make_test_info();
    info.addresses.push_back(mdnspp::make_ip_address("2001:db8::10"));
    return info;
}

inline uint16_t flags_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet, 2);
}

inline uint16_t ancount_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet, 6);
}

inline uint16_t nscount_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet, 8);
}

inline uint16_t arcount_of(const std::vector<std::byte> &packet)
{
    return read_u16_be(packet, 10);
}

inline std::vector<std::vector<std::byte>> response_packets(const std::vector<mdnspp::testing::sent_packet> &sent)
{
    std::vector<std::vector<std::byte>> packets;
    for(const auto &packet : sent)
    {
        if((flags_of(packet.data) & 0x8400) == 0x8400)
            packets.push_back(packet.data);
    }
    return packets;
}

inline bool within_bound_or_lone_txt(const std::vector<std::byte> &packet)
{
    constexpr std::size_t target = 1452;
    const bool lone_txt = ancount_of(packet) == 1 && arcount_of(packet) == 0;
    return packet.size() <= target || (lone_txt && std::ranges::any_of(parse_response(packet), [](const auto &rv)
    {
        return std::holds_alternative<mdnspp::record_txt>(rv);
    }));
}

template <typename Record>
std::size_t count_records(const std::vector<std::vector<std::byte>> &packets, std::string_view owner)
{
    std::size_t count = 0;
    for(const auto &packet : packets)
    {
        for(const auto &rv : parse_response(packet))
        {
            const auto *record = std::get_if<Record>(&rv);
            if(record && record->name.str() == owner)
                ++count;
        }
    }
    return count;
}

template <typename Record>
std::size_t count_flushed(const std::vector<std::vector<std::byte>> &packets)
{
    std::size_t count = 0;
    for(const auto &packet : packets)
    {
        for(const auto &rv : parse_response(packet))
        {
            const auto *record = std::get_if<Record>(&rv);
            if(record && record->cache_flush)
                ++count;
        }
    }
    return count;
}

inline bool every_packet_bounded(const std::vector<std::vector<std::byte>> &packets)
{
    return std::ranges::all_of(packets, within_bound_or_lone_txt);
}

#endif

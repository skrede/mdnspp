#ifndef HPP_GUARD_MDNSPP_SERVER_NSEC_WIRE_H
#define HPP_GUARD_MDNSPP_SERVER_NSEC_WIRE_H

#include "helpers.h"

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>

struct nsec_view
{
    uint32_t ttl;
    uint16_t rclass;
    std::vector<uint8_t> bitmap;
};

inline bool skip_questions(const std::vector<std::byte> &packet, std::size_t &offset)
{
    const std::span<const std::byte> data(packet);
    for(uint16_t i = 0; i < read_u16_be(packet, 4); ++i)
    {
        if(!mdnspp::detail::skip_dns_name(data, offset))
            return false;
        offset += 4;
    }
    return true;
}

inline nsec_view read_nsec(std::span<const std::byte> data, std::size_t offset, uint16_t rclass, uint32_t ttl)
{
    std::size_t at = offset;
    mdnspp::detail::skip_dns_name(data, at);
    const auto length = static_cast<std::size_t>(data[at + 1]);
    nsec_view view{ttl, rclass, {}};
    for(std::size_t i = 0; i < length; ++i)
        view.bitmap.push_back(static_cast<uint8_t>(data[at + 2 + i]));
    return view;
}

inline std::vector<nsec_view> nsecs_in(const std::vector<std::byte> &packet)
{
    std::vector<nsec_view> found;
    const std::span<const std::byte> data(packet);
    std::size_t offset = 12;
    if(!skip_questions(packet, offset))
        return found;
    const uint32_t total = uint32_t{read_u16_be(packet, 6)} + read_u16_be(packet, 8) + read_u16_be(packet, 10);
    for(uint32_t i = 0; i < total && mdnspp::detail::skip_dns_name(data, offset) && offset + 10 <= packet.size(); ++i)
    {
        const uint16_t rdlength = read_u16_be(packet, offset + 8);
        if(read_u16_be(packet, offset) == mdnspp::detail::to_underlying(dns_type::nsec))
            found.push_back(read_nsec(data, offset + 10, read_u16_be(packet, offset + 2),
                                      mdnspp::detail::read_u32_be(packet.data() + offset + 4)));
        offset += 10 + rdlength;
    }
    return found;
}

inline std::vector<nsec_view> nsecs_sent(const std::vector<mdnspp::testing::sent_packet> &sent)
{
    std::vector<nsec_view> found;
    for(const auto &packet : sent)
    {
        if(packet.data.size() < 12 || (read_u16_be(packet.data, 2) & 0x8400) != 0x8400)
            continue;
        for(auto &view : nsecs_in(packet.data))
            found.push_back(std::move(view));
    }
    return found;
}

inline std::vector<uint8_t> instance_bitmap()
{
    return {0x00, 0x00, 0x80, 0x00, 0x40};
}

inline std::vector<uint8_t> dual_stack_bitmap()
{
    return {0x40, 0x00, 0x00, 0x08};
}

#endif

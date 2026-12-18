#ifndef HPP_GUARD_MDNSPP_SUPPORT_QUERY_PACKETS_H
#define HPP_GUARD_MDNSPP_SUPPORT_QUERY_PACKETS_H

#include "support/wire_bytes.h"

#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/dns_enums.h"

#include "mdnspp/dns_name.h"

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <algorithm>
#include <string_view>

namespace mdnspp::test_support {

struct sent_question
{
    dns_name name;
    dns_type type;
    uint16_t qclass;
};

struct sent_answer
{
    dns_name name;
    dns_type type;
    std::vector<std::byte> rdata;
};

struct decoded_query
{
    std::vector<sent_question> questions;
    std::vector<sent_answer> known;
    uint16_t answers;
    bool truncated;
};

inline dns_name read_name_at(std::span<const std::byte> packet, std::size_t &offset)
{
    dns_name name{*detail::read_dns_name(packet, offset)};
    detail::skip_dns_name(packet, offset);
    return name;
}

inline sent_question read_question(std::span<const std::byte> packet, std::size_t &offset)
{
    dns_name name = read_name_at(packet, offset);
    sent_question question{name, static_cast<dns_type>(read_u16_be(packet, offset)),
                           read_u16_be(packet, offset + 2)};
    offset += 4;
    return question;
}

inline sent_answer read_answer(std::span<const std::byte> packet, std::size_t &offset)
{
    dns_name name = read_name_at(packet, offset);
    auto type = static_cast<dns_type>(read_u16_be(packet, offset));
    std::size_t rdlength = read_u16_be(packet, offset + 8);
    auto first = packet.begin() + static_cast<std::ptrdiff_t>(offset + 10);
    sent_answer answer{name, type, std::vector<std::byte>(first, first + static_cast<std::ptrdiff_t>(rdlength))};
    offset += 10 + rdlength;
    return answer;
}

inline decoded_query decode_query(std::span<const std::byte> packet)
{
    decoded_query query{{}, {}, read_u16_be(packet, 6), (std::to_integer<uint8_t>(packet[2]) & 0x02u) != 0};
    std::size_t offset = 12;
    for(uint16_t i = 0; i < read_u16_be(packet, 4); ++i)
        query.questions.push_back(read_question(packet, offset));
    for(uint16_t i = 0; i < query.answers; ++i)
        query.known.push_back(read_answer(packet, offset));
    return query;
}

inline bool asks(const decoded_query &query, std::string_view name, dns_type type)
{
    return std::ranges::any_of(query.questions, [&](const sent_question &q) {
        return q.name == dns_name{name} && q.type == type;
    });
}

inline std::size_t known_of(const decoded_query &query, std::string_view name, dns_type type)
{
    return static_cast<std::size_t>(std::ranges::count_if(query.known, [&](const sent_answer &a) {
        return a.name == dns_name{name} && a.type == type;
    }));
}

}

#endif

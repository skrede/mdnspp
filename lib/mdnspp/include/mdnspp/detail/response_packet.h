#ifndef HPP_GUARD_MDNSPP_DETAIL_RESPONSE_PACKET_H
#define HPP_GUARD_MDNSPP_DETAIL_RESPONSE_PACKET_H

#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/server_records.h"

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <numeric>
#include <algorithm>

namespace mdnspp::detail {

// RFC 6762 section 17: a packet is at most 9000 bytes with its IPv6 and UDP headers, and a response packet should
// stay within one link MTU. 1452 is 1500 minus those headers; 8952 is 9000 minus them.
// 8972 is 9000 minus an IPv4 header without options and the UDP header.
inline constexpr std::size_t response_target_payload = 1452;
inline constexpr std::size_t response_ceiling_payload = 8952;
inline constexpr std::size_t ipv4_ceiling_payload = 8972;

inline constexpr uint16_t response_flags = 0x8400;
inline constexpr uint16_t response_flags_truncated = 0x8600;

struct response_header_options
{
    uint16_t id{0};                          // legacy unicast echoes the query ID (RFC 6762 §6.7)
    bool cache_flush{true};                  // legacy unicast must not set cache-flush
    bool include_nsec{true};
    uint32_t ttl_cap{UINT32_MAX};            // legacy unicast caps TTLs (RFC 6762 §6.7)
    std::span<const std::byte> questions{};  // legacy unicast repeats the question section
    uint16_t qdcount{0};
};

struct packed_response
{
    std::vector<std::vector<std::byte>> packets;
    uint32_t oversize;
    std::vector<server_record> placed;
};

using record_unit = std::span<const server_record>;

inline std::size_t record_bytes(const server_record &record)
{
    return record.owner.size() + 10 + record.rdata.size();
}

inline std::size_t fixed_bytes(const response_header_options &hdr)
{
    return 12 + hdr.questions.size();
}

inline std::size_t unit_bytes(record_unit unit)
{
    return std::accumulate(unit.begin(), unit.end(), std::size_t{0},
                           [](std::size_t sum, const server_record &record) { return sum + record_bytes(record); });
}

inline uint32_t oversize_members(record_unit unit, const response_header_options &hdr)
{
    return static_cast<uint32_t>(std::ranges::count_if(unit, [&](const server_record &record)
    {
        return fixed_bytes(hdr) + record_bytes(record) > response_ceiling_payload;
    }));
}

// RFC 6762 section 10.2: the members of one RRset share an owner name and type.
inline std::vector<record_unit> rrsets(std::span<const server_record> records)
{
    std::vector<record_unit> units;
    for(auto first = records.begin(); first != records.end();)
    {
        auto last = std::find_if_not(first, records.end(), [&](const server_record &record)
        {
            return record.rtype == first->rtype && record.owner == first->owner;
        });
        units.emplace_back(first, last);
        first = last;
    }
    return units;
}

class packet_body
{
public:
    explicit packet_body(const response_header_options &hdr)
        : m_ancount(0)
        , m_arcount(0)
        , m_hdr(hdr)
    {
    }

    bool empty() const { return m_ancount == 0 && m_arcount == 0; }

    const response_header_options &header() const { return m_hdr; }

    const std::vector<server_record> &placed() const { return m_placed; }

    std::size_t size() const { return fixed_bytes(m_hdr) + m_answers.size() + m_additionals.size(); }

    void add_answers(record_unit unit)
    {
        for(const server_record &record : unit)
            write(record, m_answers, m_ancount);
    }

    void add_additionals(record_unit unit)
    {
        for(const server_record &record : unit)
            write(record, m_additionals, m_arcount);
    }

    std::vector<std::byte> assemble(uint16_t flags) const
    {
        std::vector<std::byte> packet;
        packet.reserve(size());
        for(uint16_t field : {m_hdr.id, flags, m_hdr.qdcount, m_ancount, uint16_t{0}, m_arcount})
            push_u16_be(packet, field);
        packet.insert(packet.end(), m_hdr.questions.begin(), m_hdr.questions.end());
        packet.insert(packet.end(), m_answers.begin(), m_answers.end());
        packet.insert(packet.end(), m_additionals.begin(), m_additionals.end());
        return packet;
    }

private:
    uint16_t m_ancount;
    uint16_t m_arcount;
    const response_header_options &m_hdr;
    std::vector<std::byte> m_answers;
    std::vector<std::byte> m_additionals;
    std::vector<server_record> m_placed;

    void write(const server_record &record, std::vector<std::byte> &section, uint16_t &count)
    {
        const uint32_t ttl = (std::min)(record.ttl, m_hdr.ttl_cap);
        if(!append_dns_rr(section, record.owner, record.rtype, ttl, record.rdata, !record.shared && m_hdr.cache_flush))
            return;
        ++count;
        m_placed.push_back(record);
    }
};

inline void append_body(packed_response &out, const packet_body &body, uint16_t flags)
{
    out.packets.push_back(body.assemble(flags));
    out.placed.insert(out.placed.end(), body.placed().begin(), body.placed().end());
}

}

#endif

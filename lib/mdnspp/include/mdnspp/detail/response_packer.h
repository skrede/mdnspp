#ifndef HPP_GUARD_MDNSPP_DETAIL_RESPONSE_PACKER_H
#define HPP_GUARD_MDNSPP_DETAIL_RESPONSE_PACKER_H

#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/response_packet.h"

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <algorithm>

namespace mdnspp::detail {

class burst_packer
{
public:
    explicit burst_packer(const response_header_options &hdr)
        : m_oversize(0)
        , m_hdr(hdr)
    {
    }

    void add_answers(std::span<const server_record> records)
    {
        for(const record_unit unit : rrsets(records))
            place_answer(unit);
    }

    void add_additionals(std::span<const server_record> records)
    {
        for(const record_unit unit : rrsets(records))
            place_additional(unit);
    }

    packed_response finish() const
    {
        packed_response out{};
        out.oversize = m_oversize;
        for(const packet_body &body : m_bodies)
        {
            if(!body.empty())
                out.packets.push_back(body.assemble(response_flags));
        }
        return out;
    }

private:
    uint32_t m_oversize;
    const response_header_options &m_hdr;
    std::vector<packet_body> m_bodies;

    bool room_in_last(std::size_t bytes) const
    {
        return !m_bodies.empty() && m_bodies.back().size() + bytes <= response_target_payload;
    }

    void place_answer(record_unit unit)
    {
        const std::size_t bytes = unit_bytes(unit);
        if(room_in_last(bytes))
            m_bodies.back().add_answers(unit);
        else if(fixed_bytes(m_hdr) + bytes <= response_target_payload)
            m_bodies.emplace_back(m_hdr).add_answers(unit);
        else
            std::ranges::for_each(unit, [&](const server_record &record) { place_member(record); });
    }

    // RFC 6762 section 10.2: only a set too large for any packet is spread, and each member keeps the flush bit.
    void place_member(const server_record &record)
    {
        const record_unit member(&record, 1);
        const std::size_t bytes = record_bytes(record);
        if(room_in_last(bytes))
            m_bodies.back().add_answers(member);
        else if(fixed_bytes(m_hdr) + bytes <= response_ceiling_payload)
            m_bodies.emplace_back(m_hdr).add_answers(member);
        else
            ++m_oversize;
    }

    void place_additional(record_unit unit)
    {
        const std::size_t bytes = unit_bytes(unit);
        auto body = std::ranges::find_if(m_bodies, [&](const packet_body &candidate)
        {
            return candidate.size() + bytes <= response_target_payload;
        });
        if(body != m_bodies.end())
            body->add_additionals(unit);
        else if(m_bodies.empty() && fixed_bytes(m_hdr) + bytes <= response_target_payload)
            m_bodies.emplace_back(m_hdr).add_additionals(unit);
    }
};

inline packed_response pack_burst(std::span<const server_record> answers,
                                  std::span<const server_record> additionals,
                                  const response_header_options &hdr)
{
    burst_packer packer(hdr);
    packer.add_answers(answers);
    packer.add_additionals(additionals);
    return packer.finish();
}

inline bool fits_answer(const packet_body &body, record_unit unit)
{
    const std::size_t limit = body.empty() ? response_ceiling_payload : response_target_payload;
    return body.size() + unit_bytes(unit) <= limit;
}

inline bool take_answers(packet_body &body, std::span<const server_record> answers, uint32_t &oversize)
{
    for(const record_unit unit : rrsets(answers))
    {
        if(!fits_answer(body, unit))
        {
            oversize += oversize_members(unit, body.header());
            return false;
        }
        body.add_answers(unit);
    }
    return true;
}

inline bool take_additionals(packet_body &body, std::span<const server_record> additionals)
{
    bool all_taken = true;
    for(const record_unit unit : rrsets(additionals))
    {
        if(body.size() + unit_bytes(unit) <= response_target_payload)
            body.add_additionals(unit);
        else
            all_taken = false;
    }
    return all_taken;
}

// RFC 6762 section 6.7: a legacy unicast reply is one packet, so what does not fit is left out and TC says so.
inline packed_response pack_single(std::span<const server_record> answers,
                                   std::span<const server_record> additionals,
                                   const response_header_options &hdr)
{
    packet_body body(hdr);
    packed_response out{};
    const bool answers_taken = take_answers(body, answers, out.oversize);
    const bool additionals_taken = take_additionals(body, additionals);
    if(!body.empty())
        out.packets.push_back(
            body.assemble(answers_taken && additionals_taken ? response_flags : response_flags_truncated));
    return out;
}

}

#endif

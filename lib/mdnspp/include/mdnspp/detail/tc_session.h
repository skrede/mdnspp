#ifndef HPP_GUARD_MDNSPP_DETAIL_TC_SESSION_H
#define HPP_GUARD_MDNSPP_DETAIL_TC_SESSION_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/byte_order.h"
#include "mdnspp/detail/server_question_section.h"

#include "mdnspp/records.h"
#include "mdnspp/endpoint.h"

#include <span>
#include <limits>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>

namespace mdnspp::detail {

// RFC 6762 section 7.2: the questions and known answers of every packet of one truncated query. The
// questions are kept as an uncompressed query packet with QCLASS verbatim, so a finished sequence is matched
// exactly like an immediate query.
class tc_session
{
public:
    tc_session()
        : m_packets(0)
        , m_query(query_header())
        , m_known_answers()
    {
    }

    void add(std::span<const std::byte> packet)
    {
        ++m_packets;
        append_questions(packet);
        collect_known_answers(packet);
    }

    std::span<const std::byte> query() const noexcept { return m_query; }

    std::span<const mdns_record_variant> known_answers() const noexcept { return m_known_answers; }

    uint16_t question_count() const noexcept { return read_u16_be(m_query.data() + 4); }

    std::size_t continuations() const noexcept { return m_packets == 0 ? 0 : m_packets - 1; }

private:
    std::size_t m_packets;
    std::vector<std::byte> m_query;
    std::vector<mdns_record_variant> m_known_answers;

    static std::vector<std::byte> query_header()
    {
        std::vector<std::byte> packet;
        append_query_header(packet, 0, 0);
        return packet;
    }

    void append_questions(std::span<const std::byte> packet)
    {
        if(packet.size() < 12)
            return;
        uint16_t declared = read_u16_be(packet.data() + 4);
        uint16_t stored = question_count();
        std::size_t offset = 12;
        for(uint16_t i = 0; i < declared && stored < (std::numeric_limits<uint16_t>::max)(); ++i)
        {
            if(!append_uncompressed_question(m_query, packet, offset, 0xFFFFu))
                break;
            ++stored;
        }
        m_query[4] = static_cast<std::byte>(stored >> 8);
        m_query[5] = static_cast<std::byte>(stored & 0xFFu);
    }

    void collect_known_answers(std::span<const std::byte> packet)
    {
        walk_dns_frame(packet, endpoint{},
                       [this](mdns_record_variant record, const dns_frame_header &, dns_section section)
                       {
                           auto rclass = std::visit([](const auto &r) { return r.rclass; }, record);
                           if(section == dns_section::answer && rclass == dns_class::in)
                               m_known_answers.push_back(std::move(record));
                       });
    }
};

}

#endif

#ifndef HPP_GUARD_MDNSPP_SUPPORT_TC_PACKETS_H
#define HPP_GUARD_MDNSPP_SUPPORT_TC_PACKETS_H

#include "support/wire_bytes.h"

#include "mdnspp/detail/dns_record_encode.h"

#include "mdnspp/records.h"

#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <string_view>

namespace mdnspp::test_support {

struct tc_question
{
    std::string_view name;
    dns_type qtype;
    bool qu;
};

struct tc_packet_spec
{
    bool truncated;
    uint16_t answer_class;
    bool answers_in_additional;
    std::vector<tc_question> questions;
    std::vector<mdns_record_variant> known_answers;

    tc_packet_spec()
        : truncated(true)
        , answer_class(1)
        , answers_in_additional(false)
        , questions()
        , known_answers()
    {
    }
};

inline std::vector<mdns_record_variant> filler_records(std::size_t first, std::size_t count)
{
    std::vector<mdns_record_variant> records;
    for(std::size_t i = first; i < first + count; ++i)
    {
        record_a a;
        a.name = "filler" + std::to_string(i) + ".local.";
        a.ttl = 120;
        a.rclass = dns_class::in;
        a.address_string = "10.0." + std::to_string(i / 256) + "." + std::to_string(i % 256);
        records.push_back(std::move(a));
    }
    return records;
}

inline std::vector<std::byte> encode_known_answer(const mdns_record_variant &record, uint16_t rclass)
{
    std::vector<std::byte> rr;
    detail::append_known_answer(rr, record);
    if(rr.empty() || rclass == 1)
        return rr;

    std::size_t at = 0;
    while(rr[at] != std::byte{0})
        at += std::to_integer<std::size_t>(rr[at]) + 1;
    at += 3;
    rr[at] = static_cast<std::byte>(static_cast<uint8_t>(rclass >> 8));
    rr[at + 1] = static_cast<std::byte>(static_cast<uint8_t>(rclass & 0xFF));
    return rr;
}

inline void append_question(std::vector<std::byte> &body, const tc_question &q)
{
    auto name = encode_name(q.name);
    body.insert(body.end(), name.begin(), name.end());
    push_u16_be(body, detail::to_underlying(q.qtype));
    push_u16_be(body, q.qu ? uint16_t{0x8001} : uint16_t{0x0001});
}

inline std::vector<std::byte> build_tc_packet(const tc_packet_spec &spec)
{
    std::vector<std::byte> body;
    for(const auto &q : spec.questions)
        append_question(body, q);

    uint16_t records = 0;
    for(const auto &ka : spec.known_answers)
    {
        auto rr = encode_known_answer(ka, spec.answer_class);
        body.insert(body.end(), rr.begin(), rr.end());
        if(!rr.empty())
            ++records;
    }

    std::vector<std::byte> packet;
    push_u16_be(packet, 0);
    push_u16_be(packet, spec.truncated ? uint16_t{0x0200} : uint16_t{0});
    push_u16_be(packet, static_cast<uint16_t>(spec.questions.size()));
    push_u16_be(packet, spec.answers_in_additional ? uint16_t{0} : records);
    push_u16_be(packet, 0);
    push_u16_be(packet, spec.answers_in_additional ? records : uint16_t{0});
    packet.insert(packet.end(), body.begin(), body.end());
    return packet;
}

}

#endif

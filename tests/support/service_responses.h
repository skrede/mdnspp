#ifndef HPP_GUARD_MDNSPP_SUPPORT_SERVICE_RESPONSES_H
#define HPP_GUARD_MDNSPP_SUPPORT_SERVICE_RESPONSES_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/ip_address_ops.h"
#include "mdnspp/detail/dns_record_encode.h"
#include "mdnspp/detail/dns_service_records.h"

#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <chrono>
#include <vector>
#include <climits>
#include <cstddef>
#include <cstdint>

namespace mdnspp::test_support {

namespace response_layout {

using bytes = std::vector<std::byte>;

struct response_ttls
{
    uint32_t ptr;
    uint32_t srv;
    uint32_t txt;
    uint32_t a;
    uint32_t aaaa;
};

// A cap below UINT32_MAX limits every TTL for legacy unicast responses (RFC 6762 section 6.7).
inline response_ttls ttls_for(const service_options &opts, uint32_t legacy_unicast_cap)
{
    auto ttl_for = [&](std::chrono::seconds t) -> uint32_t {
        return detail::wire_ttl(t, legacy_unicast_cap);
    };
    return {ttl_for(opts.ptr_ttl), ttl_for(opts.srv_ttl), ttl_for(opts.txt_ttl), ttl_for(opts.a_ttl),
            ttl_for(opts.aaaa_ttl)};
}

class response_section
{
public:
    response_section()
        : m_count(0)
    {
    }

    // RFC 6762 section 10.2: PTR is shared and never cache-flush; SRV, A, AAAA and TXT are unique.
    void add(const bytes &name, dns_type rtype, uint32_t ttl, const bytes &rdata)
    {
        bool unique = rtype == dns_type::srv || rtype == dns_type::a || rtype == dns_type::aaaa ||
            rtype == dns_type::txt;
        if(detail::append_dns_rr(m_bytes, name, rtype, ttl, rdata, unique))
            ++m_count;
    }

    void add_addresses(const detail::service_wire_records &w, const response_ttls &ttls, address_family family)
    {
        for(const ip_address &address : w.addresses)
        {
            if(address.family != family)
                continue;
            const bool ipv4 = family == address_family::ipv4;
            add(w.name_hostname, ipv4 ? dns_type::a : dns_type::aaaa, ipv4 ? ttls.a : ttls.aaaa,
                detail::encode_address_rdata(address));
        }
    }

    void add_addresses(const detail::service_wire_records &w, const response_ttls &ttls)
    {
        add_addresses(w, ttls, address_family::ipv4);
        add_addresses(w, ttls, address_family::ipv6);
    }

    uint16_t count() const { return m_count; }

    const bytes &data() const { return m_bytes; }

private:
    uint16_t m_count;
    bytes m_bytes;
};

inline void add_any_answers(response_section &answers, const detail::service_wire_records &w,
                            const response_ttls &ttls)
{
    answers.add(w.name_service_type, dns_type::ptr, ttls.ptr, w.rdata_ptr);
    answers.add(w.name_service_name, dns_type::srv, ttls.srv, w.rdata_srv);
    answers.add_addresses(w, ttls);
    answers.add(w.name_service_name, dns_type::txt, ttls.txt, w.rdata_txt);
}

inline bool add_address_answers(response_section &answers, dns_type qtype, const detail::service_wire_records &w,
                                const response_ttls &ttls)
{
    if(qtype != dns_type::a && qtype != dns_type::aaaa)
        return false;
    answers.add_addresses(w, ttls, qtype == dns_type::a ? address_family::ipv4 : address_family::ipv6);
    return true;
}

inline bool add_answer_records(response_section &answers, dns_type qtype, const detail::service_wire_records &w,
                               const response_ttls &ttls)
{
    switch(qtype)
    {
    case dns_type::ptr:
        answers.add(w.name_service_type, dns_type::ptr, ttls.ptr, w.rdata_ptr);
        return true;
    case dns_type::srv:
        answers.add(w.name_service_name, dns_type::srv, ttls.srv, w.rdata_srv);
        return true;
    case dns_type::txt:
        answers.add(w.name_service_name, dns_type::txt, ttls.txt, w.rdata_txt);
        return true;
    case dns_type::any:
        add_any_answers(answers, w, ttls);
        return true;
    default:
        return add_address_answers(answers, qtype, w, ttls);
    }
}

// The TXT record is mandatory for a DNS-SD instance (RFC 6763 section 6.1), so a PTR answer always carries it.
inline void add_additional_records(response_section &additional, dns_type qtype,
                                   const detail::service_wire_records &w, const response_ttls &ttls)
{
    if(qtype == dns_type::ptr)
    {
        additional.add(w.name_service_name, dns_type::srv, ttls.srv, w.rdata_srv);
        additional.add_addresses(w, ttls);
        additional.add(w.name_service_name, dns_type::txt, ttls.txt, w.rdata_txt);
    }
    else if(qtype == dns_type::srv)
        additional.add_addresses(w, ttls);
}

inline bytes assemble_response(const response_section &answers, const response_section &additional)
{
    bytes packet;
    packet.reserve(12 + answers.data().size() + additional.data().size());
    detail::push_u16_be(packet, 0x0000);
    detail::push_u16_be(packet, 0x8400);
    detail::push_u16_be(packet, 0x0000);
    detail::push_u16_be(packet, answers.count());
    detail::push_u16_be(packet, 0x0000);
    detail::push_u16_be(packet, additional.count());
    packet.insert(packet.end(), answers.data().begin(), answers.data().end());
    packet.insert(packet.end(), additional.data().begin(), additional.data().end());
    return packet;
}

}

// RFC 6762 section 6 response layout with RFC 6763 DNS-SD additional records; empty for an unsupported query type
// or an address query whose address is unset. Independent of the library's packer so a test can play a peer.
inline std::vector<std::byte> build_dns_response(const service_info &info, dns_type qtype,
                                                 const service_options &opts,
                                                 uint32_t legacy_unicast_cap = UINT32_MAX)
{
    auto ttls = response_layout::ttls_for(opts, legacy_unicast_cap);
    auto w = detail::encode_service_records(info);
    if(!w.valid)
        return {};
    if(qtype == dns_type::a && !detail::has_family(w.addresses, address_family::ipv4))
        return {};
    if(qtype == dns_type::aaaa && !detail::has_family(w.addresses, address_family::ipv6))
        return {};
    response_layout::response_section answers;
    response_layout::response_section additional;
    if(!response_layout::add_answer_records(answers, qtype, w, ttls))
        return {};
    response_layout::add_additional_records(additional, qtype, w, ttls);
    return response_layout::assemble_response(answers, additional);
}

}

#endif

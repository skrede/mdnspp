#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_KNOWN_ANSWER_MATCH_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_KNOWN_ANSWER_MATCH_H

#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/server_own_rdata.h"
#include "mdnspp/detail/server_enumeration_match.h"
#include "mdnspp/detail/server_known_answer_record.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"

#include <span>
#include <cstddef>
#include <cstdint>
#include <string_view>

namespace mdnspp::detail {

// RFC 6762 section 7.1: a known answer suppresses only with at least half the TTL the responder would send, so the
// thresholds derive from the per-type TTLs actually sent.
struct ka_thresholds
{
    uint32_t ptr{2250};
    uint32_t srv{60};
    uint32_t txt{2250};
    uint32_t a{60};
    uint32_t aaaa{60};
    uint32_t enumeration{2250};
};

// The name must end inside this record's RDATA, so a short RDATA cannot borrow the next record's owner.
inline bool ptr_target_is(std::span<const std::byte> data, const known_answer &ka, const dns_name &expected)
{
    auto record = data.first(ka.rdata_offset + ka.rdlength);
    auto target = read_dns_name(record, ka.rdata_offset);
    return target.has_value() && dns_name{*target} == expected;
}

// A PTR is shared by every instance of a service type, so it suppresses ours only when its target is this
// instance; otherwise a browse carrying another node's PTR would silence a live responder (RFC 6762 section 7.1).
inline bool ptr_answer_matches(std::span<const std::byte> data, const dns_name &name, const known_answer &ka,
                               const service_info &info, const ka_thresholds &th)
{
    return name == info.service_type && ka.ttl >= th.ptr && ptr_target_is(data, ka, info.service_name);
}

inline bool enumeration_answer_matches(std::span<const std::byte> data, const dns_name &name,
                                       const known_answer &ka, const service_info &info,
                                       const ka_thresholds &th)
{
    return name == dns_name{meta_query_name} && ka.ttl >= th.enumeration
        && ptr_target_is(data, ka, info.service_type);
}

// The label of our subtype whose PTR this known answer carries; empty when it names none of ours.
inline std::string_view subtype_answer_label(std::span<const std::byte> data, const dns_name &name,
                                             const known_answer &ka, const service_info &info,
                                             const ka_thresholds &th)
{
    if(ka.ttl < th.enumeration || !ptr_target_is(data, ka, info.service_name))
        return {};
    for(const auto &label : info.subtypes)
    {
        auto owner = subtype_owner_name(label, info);
        if(encode_dns_name(owner).has_value() && name == dns_name{owner})
            return label;
    }
    return {};
}

inline bool srv_answer_matches(std::span<const std::byte> data, const dns_name &name, const known_answer &ka,
                               const service_info &info, const ka_thresholds &th)
{
    if(name == info.service_name && ka.ttl >= th.srv && ka.rdlength >= 6)
    {
        const std::byte *rdata = data.data() + ka.rdata_offset;
        uint16_t prio = read_u16_be(rdata);
        uint16_t weight = read_u16_be(rdata + 2);
        uint16_t port = read_u16_be(rdata + 4);
        auto record = data.first(ka.rdata_offset + ka.rdlength);
        auto target = read_dns_name(record, ka.rdata_offset + 6);
        return prio == info.priority && weight == info.weight && port == info.port
            && target.has_value() && dns_name{*target} == info.hostname;
    }
    return false;
}

inline bool known_answer_matches(std::span<const std::byte> data, const known_answer &ka, const own_rdata &ours,
                                 const service_info &info, const ka_thresholds &th)
{
    dns_name name{ka.name};
    auto rdata = data.subspan(ka.rdata_offset, ka.rdlength);
    switch(ka.rtype)
    {
    case dns_type::ptr:  return ptr_answer_matches(data, name, ka, info, th);
    case dns_type::srv:  return srv_answer_matches(data, name, ka, info, th);
    case dns_type::a:
        return name == info.hostname && ka.ttl >= th.a && owns_address(ours.addresses, address_family::ipv4, rdata);
    case dns_type::aaaa:
        return name == info.hostname && ka.ttl >= th.aaaa && owns_address(ours.addresses, address_family::ipv6, rdata);
    case dns_type::txt:  return name == info.service_name && ka.ttl >= th.txt && rdata_equals(rdata, ours.txt);
    default:             return false;
    }
}

}

#endif

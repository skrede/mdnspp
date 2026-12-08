#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_KNOWN_ANSWER_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_KNOWN_ANSWER_H

#include "mdnspp/detail/dns_read.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/dns_record_encode.h"
#include "mdnspp/detail/server_record_match.h"
#include "mdnspp/detail/server_known_answer_match.h"
#include "mdnspp/detail/server_known_answer_record.h"

#include "mdnspp/records.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <span>
#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <variant>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

// RFC 6762 section 10.2: "it MUST send the entire RRSet", so a and aaaa are set only when every address of that
// family is known; a partial set sent with the cache-flush bit would evict the addresses left out.
struct suppression_mask
{
    bool ptr{false};
    bool srv{false};
    bool a{false};
    bool aaaa{false};
    bool txt{false};
    bool meta{false};
    std::vector<std::string> subtypes{};
    std::vector<ip_address> known_addresses{};
};

inline void settle_address_suppression(suppression_mask &mask, std::span<const ip_address> ours)
{
    mask.a = every_address_known(mask.known_addresses, ours, address_family::ipv4);
    mask.aaaa = every_address_known(mask.known_addresses, ours, address_family::ipv6);
}

inline ka_thresholds make_ka_thresholds(const service_options &opts, double fraction)
{
    auto th = [fraction](std::chrono::seconds ttl) -> uint32_t {
        return static_cast<uint32_t>(static_cast<double>(wire_ttl(ttl)) * fraction);
    };
    return ka_thresholds{
        .ptr         = th(opts.ptr_ttl),
        .srv         = th(opts.srv_ttl),
        .txt         = th(opts.txt_ttl),
        .a           = th(opts.a_ttl),
        .aaaa        = th(opts.aaaa_ttl),
        .enumeration = th(opts.fallback_record_ttl),
    };
}

inline void mark_suppressed_type(suppression_mask &mask, dns_type rtype)
{
    switch(rtype)
    {
    case dns_type::ptr:  mask.ptr  = true; break;
    case dns_type::srv:  mask.srv  = true; break;
    case dns_type::txt:  mask.txt  = true; break;
    default: break;
    }
}

inline void mark_known_address(suppression_mask &mask, std::string_view text)
{
    std::error_code ec;
    const ip_address address = make_ip_address(text, ec);
    if(!ec)
        mask.known_addresses.push_back(address);
}

inline void mark_suppressed_record(suppression_mask &mask, const mdns_record_variant &rec,
                                   const service_info &info)
{
    if(const auto *a = std::get_if<record_a>(&rec))
        mark_known_address(mask, a->address_string);
    else if(const auto *aaaa = std::get_if<record_aaaa>(&rec))
        mark_known_address(mask, aaaa->address_string);
    else if(const auto *ptr = std::get_if<record_ptr>(&rec); ptr == nullptr)
        mark_suppressed_type(mask, record_type(rec));
    else if(enumeration_matches_ours(*ptr, info))
        mask.meta = true;
    else if(auto label = subtype_matching_ours(*ptr, info); !label.empty())
        mask.subtypes.emplace_back(label);
    else
        mask.ptr = true;
}

inline uint32_t record_threshold(const mdns_record_variant &rec, const service_info &info,
                                 const ka_thresholds &th)
{
    switch(record_type(rec))
    {
    case dns_type::ptr:  return std::get<record_ptr>(rec).name == info.service_type ? th.ptr : th.enumeration;
    case dns_type::srv:  return th.srv;
    case dns_type::a:    return th.a;
    case dns_type::aaaa: return th.aaaa;
    default:             return th.txt;
    }
}

// The TC accumulation path (RFC 6762 sections 7.1, 7.2): a record suppresses only when it is ours and its TTL
// clears the per-type threshold.
inline suppression_mask suppress_from_records(std::span<const mdns_record_variant> records,
                                              const service_info &info,
                                              const ka_thresholds &th)
{
    suppression_mask mask;
    for(const auto &rec : records)
    {
        uint32_t ttl = std::visit([](const auto &r) { return r.ttl; }, rec);
        if(record_matches_ours(rec, info) && ttl >= record_threshold(rec, info, th))
            mark_suppressed_record(mask, rec, info);
    }
    settle_address_suppression(mask, encode_own_rdata(info).addresses);
    return mask;
}

inline void mark_shared_ptr_answer(suppression_mask &mask, std::span<const std::byte> data, const known_answer &ka,
                                   const service_info &info, const ka_thresholds &th)
{
    dns_name name{ka.name};
    if(enumeration_answer_matches(data, name, ka, info, th))
        mask.meta = true;
    else if(auto label = subtype_answer_label(data, name, ka, info, th); !label.empty())
        mask.subtypes.emplace_back(label);
}

inline void mark_known_answer(suppression_mask &mask, std::span<const std::byte> data, const known_answer &ka,
                              const own_rdata &ours, const service_info &info, const ka_thresholds &th)
{
    const auto rdata = data.subspan(ka.rdata_offset, ka.rdlength);
    if(!known_answer_matches(data, ka, ours, info, th))
    {
        if(ka.rtype == dns_type::ptr)
            mark_shared_ptr_answer(mask, data, ka, info, th);
    }
    else if(ka.rtype == dns_type::a || ka.rtype == dns_type::aaaa)
        mask.known_addresses.push_back(decode_address_rdata(address_record_family(ka.rtype), rdata));
    else
        mark_suppressed_type(mask, ka.rtype);
}

// The known-answer (Answer) section starts at offset; an answer suppresses when its name, type, class and rdata
// match our record and its TTL clears the per-type threshold (RFC 6762 section 7.1).
inline suppression_mask parse_known_answers(std::span<const std::byte> data, size_t offset,
                                            const service_info &info,
                                            const ka_thresholds &th = {})
{
    suppression_mask mask;
    if(data.size() < 12)
        return mask;
    uint16_t ancount = read_u16_be(data.data() + 6);
    own_rdata ours = encode_own_rdata(info);
    for(uint16_t i = 0; i < ancount; ++i)
    {
        auto ka = read_known_answer(data, offset);
        if(!ka.has_value())
            break;
        if(ka->rclass == to_underlying(dns_class::in))
            mark_known_answer(mask, data, *ka, ours, info, th);
    }
    settle_address_suppression(mask, ours.addresses);
    return mask;
}

}

#endif

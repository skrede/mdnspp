#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_CORRECTIVE_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_CORRECTIVE_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/ip_address_ops.h"
#include "mdnspp/detail/record_rdata_order.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/server_record_match.h"

#include "mdnspp/records.h"
#include "mdnspp/ip_address.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <span>
#include <cstdint>
#include <variant>

namespace mdnspp::detail {

inline uint32_t own_ttl(const mdns_record_variant &rec, const service_info &info, const service_options &opts)
{
    switch(record_type(rec))
    {
    case dns_type::ptr:
        return wire_ttl(std::get<record_ptr>(rec).name == info.service_type ? opts.ptr_ttl : opts.fallback_record_ttl);
    case dns_type::srv:  return wire_ttl(opts.srv_ttl);
    case dns_type::a:    return wire_ttl(opts.a_ttl);
    case dns_type::aaaa: return wire_ttl(opts.aaaa_ttl);
    default:             return wire_ttl(opts.txt_ttl);
    }
}

// RFC 6762 section 6.6: "If the TTL of B's resource record given in the message is less than half the true TTL
// from A's point of view, then A MUST mark its record to be announced via multicast." A TTL 0 record is a goodbye,
// possibly our own looped back, and is left to the cache.
inline bool needs_correction(const mdns_record_variant &rec, const service_info &info, const service_options &opts)
{
    const uint32_t observed = std::visit([](const auto &r) { return r.ttl; }, rec);
    return observed != 0 && record_class(rec) == dns_class::in && record_matches_ours(rec, info)
        && 2 * uint64_t{observed} < uint64_t{own_ttl(rec, info, opts)};
}

inline answer_plan corrective_plan(std::span<const mdns_record_variant> records, const service_info &info,
                                   const service_options &opts)
{
    suppression_mask marked;
    for(const auto &rec : records)
    {
        if(needs_correction(rec, info, opts))
            mark_suppressed_record(marked, rec, info);
    }
    answer_plan plan;
    plan.ptr = marked.ptr;
    plan.srv = marked.srv;
    plan.txt = marked.txt;
    plan.a = has_family(marked.known_addresses, address_family::ipv4);
    plan.aaaa = has_family(marked.known_addresses, address_family::ipv6);
    plan.meta = marked.meta;
    for(const auto &label : marked.subtypes)
        plan.add_subtype(label);
    return plan;
}

}

#endif

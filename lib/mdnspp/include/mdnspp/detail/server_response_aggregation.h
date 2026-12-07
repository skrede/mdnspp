#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_RESPONSE_AGGREGATION_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_RESPONSE_AGGREGATION_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/response_packer.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/dns_service_records.h"

#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <iterator>
#include <algorithm>

namespace mdnspp::detail {

inline bool answers_type(const answer_plan &plan, dns_type type)
{
    switch(type)
    {
    case dns_type::ptr:
        return plan.ptr;
    case dns_type::srv:
        return plan.srv;
    case dns_type::txt:
        return plan.txt;
    case dns_type::a:
        return plan.a;
    case dns_type::aaaa:
        return plan.aaaa;
    default:
        return false;
    }
}

// RFC 6763 section 12: a PTR answer pulls SRV, TXT and the addresses; an SRV answer pulls the addresses.
// RFC 6762 section 6.2: "it SHOULD also place any records of the other address type with the same name into the
// additional section, if there is space in the message".
inline bool pulls_type(const answer_plan &plan, dns_type type)
{
    switch(type)
    {
    case dns_type::srv:
    case dns_type::txt:
        return plan.ptr;
    case dns_type::a:
        return plan.ptr || plan.srv || plan.aaaa;
    case dns_type::aaaa:
        return plan.ptr || plan.srv || plan.a;
    default:
        return false;
    }
}

inline void add_nsec_record(std::vector<server_record> &records, const std::vector<std::byte> &owner_name,
                            nsec_owner owner, const service_info &info, uint32_t ttl)
{
    auto rdata = nsec_rdata(owner_name, owner, info);
    if(!rdata.empty())
        records.push_back({owner_name, dns_type::nsec, std::move(rdata), ttl, true});
}

// RFC 6762 section 6.1: the NSEC owner is the queried name whose type does not exist; its bitmap lists the types
// that do.
inline void add_planned_nsec(std::vector<server_record> &records, const answer_plan &plan,
                             const service_wire_records &w, const service_info &info, const service_options &opts)
{
    const uint32_t ttl = wire_ttl(opts.fallback_record_ttl);
    if(plan.nsec_service_type)
        add_nsec_record(records, w.name_service_type, nsec_owner::service_type, info, ttl);
    if(plan.nsec_service_name)
        add_nsec_record(records, w.name_service_name, nsec_owner::service_name, info, ttl);
    if(plan.nsec_hostname)
        add_nsec_record(records, w.name_hostname, nsec_owner::hostname, info, ttl);
}

inline std::vector<server_record> pick_answers(const std::vector<server_record> &records, const answer_plan &plan)
{
    std::vector<server_record> answers;
    std::ranges::copy_if(records, std::back_inserter(answers),
                         [&](const server_record &record) { return answers_type(plan, record.rtype); });
    return answers;
}

inline std::vector<server_record> pick_additionals(const std::vector<server_record> &records,
                                                   const answer_plan &plan)
{
    std::vector<server_record> additionals;
    std::ranges::copy_if(records, std::back_inserter(additionals), [&](const server_record &record)
    {
        return !answers_type(plan, record.rtype) && pulls_type(plan, record.rtype);
    });
    return additionals;
}

inline packed_response build_answer_packets(const service_info &info, const answer_plan &plan,
                                            const service_options &opts,
                                            const response_header_options &hdr = {}, bool single = false)
{
    const service_wire_records w = encode_service_records(info);
    if(plan.empty() || !w.valid)
        return {};
    const std::vector<server_record> records = service_records(w, opts);
    auto answers = pick_answers(records, plan);
    auto additionals = answers.empty() ? std::vector<server_record>{} : pick_additionals(records, plan);
    if(hdr.include_nsec)
        add_planned_nsec(additionals, plan, w, info, opts);
    return single ? pack_single(answers, additionals, hdr) : pack_burst(answers, additionals, hdr);
}

// The QU quarter-TTL rule (RFC 6762 section 5.4) uses the smallest TTL a plan would send.
inline std::chrono::seconds min_planned_ttl(const answer_plan &plan, const service_options &opts)
{
    auto min_ttl = (std::chrono::seconds::max)();
    if(plan.ptr)  min_ttl = (std::min)(min_ttl, opts.ptr_ttl);
    if(plan.srv)  min_ttl = (std::min)(min_ttl, opts.srv_ttl);
    if(plan.txt)  min_ttl = (std::min)(min_ttl, opts.txt_ttl);
    if(plan.a)    min_ttl = (std::min)(min_ttl, opts.a_ttl);
    if(plan.aaaa) min_ttl = (std::min)(min_ttl, opts.aaaa_ttl);
    if(min_ttl == (std::chrono::seconds::max)())
        min_ttl = opts.fallback_record_ttl;
    return min_ttl;
}

// RFC 6762 section 5.4: a QU question is still answered by multicast when the record was not multicast within the
// last quarter of its TTL, so passive listeners and new joiners see it.
template <typename TimePoint>
inline bool qu_requires_multicast(TimePoint last_multicast, TimePoint now, std::chrono::seconds min_ttl)
{
    return (now - last_multicast) > min_ttl / 4;
}

}

#endif

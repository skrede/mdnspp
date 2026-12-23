#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_RESPONSE_AGGREGATION_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_RESPONSE_AGGREGATION_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_write.h"
#include "mdnspp/detail/server_nsec.h"
#include "mdnspp/detail/server_records.h"
#include "mdnspp/detail/response_packer.h"
#include "mdnspp/detail/server_answer_plan.h"
#include "mdnspp/detail/dns_service_records.h"

#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"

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

// RFC 6763 section 12.1: "When including a DNS-SD Service Instance Enumeration or Selective Instance Enumeration
// (subtype) PTR record in a response packet, the server/responder SHOULD include the following additional records:
// o  The SRV record(s) named in the PTR rdata. o  The TXT record(s) named in the PTR rdata. o  All address records
// (type "A" and "AAAA") named in the SRV rdata." An SRV answer pulls the addresses.
// RFC 6762 section 6.2: "it SHOULD also place any records of the other address type with the same name into the
// additional section, if there is space in the message".
inline bool pulls_type(const answer_plan &plan, dns_type type)
{
    switch(type)
    {
    case dns_type::srv:
    case dns_type::txt:
        return plan.ptr || !plan.subtypes.empty();
    case dns_type::a:
        return plan.ptr || !plan.subtypes.empty() || plan.srv || plan.aaaa;
    case dns_type::aaaa:
        return plan.ptr || !plan.subtypes.empty() || plan.srv || plan.a;
    default:
        return false;
    }
}

inline void add_nsec_record(std::vector<server_record> &records, const std::vector<std::byte> &owner_name,
                            nsec_owner owner, const service_info &info, const service_options &opts)
{
    auto rdata = nsec_rdata(owner_name, owner, info);
    if(!rdata.empty())
        records.push_back({owner_name, dns_type::nsec, std::move(rdata), nsec_ttl(owner, info, opts), true});
}

// RFC 6762 section 6.1: the NSEC owner is the queried name whose type does not exist; its bitmap lists the types
// that do.
inline void add_planned_nsec(std::vector<server_record> &records, const answer_plan &plan,
                             const service_wire_records &w, const service_info &info, const service_options &opts)
{
    if(plan.nsec_service_name)
        add_nsec_record(records, w.name_service_name, nsec_owner::service_name, info, opts);
    if(plan.nsec_hostname)
        add_nsec_record(records, w.name_hostname, nsec_owner::hostname, info, opts);
}

inline std::vector<server_record> pick_answers(const std::vector<server_record> &records, const answer_plan &plan)
{
    std::vector<server_record> answers;
    std::ranges::copy_if(records, std::back_inserter(answers),
                         [&](const server_record &record) { return answers_type(plan, record.rtype); });
    return answers;
}

inline void add_enumeration_answers(std::vector<server_record> &answers, const answer_plan &plan,
                                    const service_info &info, const service_options &opts)
{
    if(plan.meta)
    {
        if(auto record = enumeration_record(info, opts); record.has_value())
            answers.push_back(std::move(*record));
    }
    for(const auto &label : plan.subtypes)
    {
        if(auto record = subtype_record(label, info, opts); record.has_value())
            answers.push_back(std::move(*record));
    }
}

struct keep_all
{
    bool operator()(const server_record &) const noexcept { return true; }
};

template <typename Keep>
std::vector<server_record> pick_additionals(const std::vector<server_record> &records, const answer_plan &plan,
                                            Keep keep)
{
    std::vector<server_record> additionals;
    std::ranges::copy_if(records, std::back_inserter(additionals), [&](const server_record &record)
    {
        return !answers_type(plan, record.rtype) && pulls_type(plan, record.rtype) && keep(record);
    });
    return additionals;
}

// Additional records are optional, so a caller may leave out those it must not send now.
template <typename Keep = keep_all>
packed_response build_answer_packets(const service_info &info, const answer_plan &plan, const service_options &opts,
                                     const response_header_options &hdr = {}, bool single = false, Keep keep = {})
{
    const service_wire_records w = encode_service_records(info);
    if(plan.empty() || !w.valid)
        return {};
    const std::vector<server_record> records = service_records(w, opts);
    auto answers = pick_answers(records, plan);
    add_enumeration_answers(answers, plan, info, opts);
    auto additionals = answers.empty() ? std::vector<server_record>{} : pick_additionals(records, plan, keep);
    if(hdr.include_nsec)
        add_planned_nsec(additionals, plan, w, info, opts);
    return single ? pack_single(answers, additionals, hdr) : pack_burst(answers, additionals, hdr);
}

}

#endif

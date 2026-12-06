#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_CONFLICTS_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_CONFLICTS_H

#include "mdnspp/detail/compat.h"
#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/dns_frame.h"
#include "mdnspp/detail/dns_query.h"
#include "mdnspp/detail/byte_order.h"
#include "mdnspp/detail/sibling_records.h"
#include "mdnspp/detail/server_authority.h"
#include "mdnspp/detail/server_own_history.h"
#include "mdnspp/detail/server_record_match.h"
#include "mdnspp/detail/server_probe_announce.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/endpoint.h"
#include "mdnspp/service_info.h"

#include <span>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>

namespace mdnspp::detail {

enum class probe_verdict : uint8_t
{
    none,
    conflict,
    deferred,
};

// RFC 6762 section 9 never treats identical rdata as inconsistent, so a record equal to ours or published by a
// group member is no conflict although section 8.1 counts any answer while probing. An identity we announced in
// the last ten seconds is still ours.
template <typename Clock>
bool response_conflicts(std::span<const std::byte> data, const service_info &info, const sibling_membership &siblings,
                        const announced_history<Clock> &announced)
{
    bool conflict = false;
    walk_dns_frame(data, endpoint{}, [&](mdns_record_variant rv)
    {
        if(siblings.owns(rv) || record_matches_ours(rv, info) || announced.recognizes(rv))
            return;
        std::visit([&](const auto &rec)
        {
            if(rec.name == info.service_name || (owns_host(info) && rec.name == info.hostname))
                conflict = true;
        }, rv);
    });
    return conflict;
}

inline std::vector<authority_record> our_authority_records(const service_info &info)
{
    std::vector<authority_record> records;
    for(auto &rec : build_proposed_records(info))
    {
        const bool address = rec.rtype == dns_type::a || rec.rtype == dns_type::aaaa;
        records.push_back(authority_record{dns_name{address ? info.hostname : info.service_name},
                                           tiebreak_record{to_underlying(dns_class::in), to_underlying(rec.rtype),
                                                           std::move(rec.rdata)}});
    }
    return records;
}

inline std::vector<tiebreak_record> records_named(const std::vector<authority_record> &records, const dns_name &owner)
{
    std::vector<tiebreak_record> named;
    for(const auto &rec : records)
    {
        if(rec.owner == owner)
            named.push_back(rec.record);
    }
    return named;
}

inline bool loses_on_name(const std::vector<authority_record> &ours, const std::vector<authority_record> &theirs,
                          const dns_name &name)
{
    auto peer = records_named(theirs, name);
    return !peer.empty() && compare_record_sets(records_named(ours, name), std::move(peer)) < 0;
}

// RFC 6762 section 8.2.1 compares the records answering each probe question, so each probed name is decided by
// its own records. Our own looped-back probe compares equal on every name: an exact tie is not a conflict.
inline probe_verdict tiebreak(std::span<const std::byte> probe, const service_info &info)
{
    auto theirs = extract_authority_records(probe);
    if(theirs.empty())
        return probe_verdict::conflict;
    auto ours = our_authority_records(info);
    if(loses_on_name(ours, theirs, info.service_name) || (owns_host(info) && loses_on_name(ours, theirs, info.hostname)))
        return probe_verdict::deferred;
    return probe_verdict::none;
}

// A response is checked against RFC 6762 section 8.1; a query carrying an authority section is a
// simultaneous probe (section 8.2).
template <typename Clock>
probe_verdict classify_probing_packet(std::span<const std::byte> data, const service_info &info,
                                      const sibling_membership &siblings, const announced_history<Clock> &announced)
{
    if(data.size() < 12)
        return probe_verdict::none;

    uint16_t flags = read_u16_be(data.data() + 2);
    if(flags & 0x8000)
        return response_conflicts(data, info, siblings, announced) ? probe_verdict::conflict : probe_verdict::none;

    uint16_t nscount = read_u16_be(data.data() + 8);
    if(nscount == 0 || !response_conflicts(data, info, siblings, announced))
        return probe_verdict::none;
    return tiebreak(data, info);
}

// RFC 6762 section 9: while announcing or live, a record with our unique name and different rdata that no other
// server of our group publishes (section 14).
template <typename Clock>
bool live_conflict(const std::vector<mdns_record_variant> &records, const service_info &info,
                   const sibling_membership &siblings, const announced_history<Clock> &announced)
{
    for(const auto &rec : records)
    {
        if(record_conflicts_ours(rec, info) && !siblings.owns(rec) && !announced.recognizes(rec))
            return true;
    }
    return false;
}

}

#endif

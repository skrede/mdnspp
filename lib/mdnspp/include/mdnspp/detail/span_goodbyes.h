#ifndef HPP_GUARD_MDNSPP_DETAIL_SPAN_GOODBYES_H
#define HPP_GUARD_MDNSPP_DETAIL_SPAN_GOODBYES_H

#include "mdnspp/detail/record_identity.h"

#include "mdnspp/records.h"

#include <set>

namespace mdnspp::detail {

using goodbye_index = std::set<mdns_record_variant, record_identity_order>;

// RFC 6762 section 10.1: a goodbye gives "the same resource record name, rrtype, rrclass, and rdata, but an RR TTL
// of zero". A span has no arrival time, so a goodbye removes its record wherever either of them sits.
inline bool is_goodbye(const mdns_record_variant &rec)
{
    return extract_ttl(rec) == 0;
}

inline bool is_cancelled(const mdns_record_variant &rec, const goodbye_index &goodbyes)
{
    return goodbyes.find(rec) != goodbyes.end();
}

}

#endif

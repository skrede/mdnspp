#ifndef HPP_GUARD_MDNSPP_DETAIL_SPAN_GOODBYES_H
#define HPP_GUARD_MDNSPP_DETAIL_SPAN_GOODBYES_H

#include "mdnspp/detail/record_identity.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <map>
#include <set>
#include <span>
#include <vector>
#include <variant>
#include <algorithm>

namespace mdnspp::detail {

using goodbye_index = std::map<dns_name, std::vector<mdns_record_variant>>;

// RFC 6762 section 10.1: a goodbye gives "the same resource record name, rrtype, rrclass, and rdata, but an RR TTL
// of zero". A span has no arrival time, so a goodbye removes its record wherever either of them sits.
inline bool is_goodbye(const mdns_record_variant &rec)
{
    return extract_ttl(rec) == 0;
}

inline goodbye_index goodbyes_in(std::span<const mdns_record_variant> records)
{
    goodbye_index goodbyes;
    for (const auto &rec : records)
        if (is_goodbye(rec))
            goodbyes[extract_name_type(rec).name].push_back(rec);
    return goodbyes;
}

inline bool is_cancelled(const mdns_record_variant &rec, const goodbye_index &goodbyes)
{
    auto same_name = goodbyes.find(extract_name_type(rec).name);
    return same_name != goodbyes.end() && std::ranges::any_of(same_name->second, [&](const auto &goodbye) {
        return record_identity_equal(goodbye, rec);
    });
}

inline std::set<dns_name> tombstones_of(const goodbye_index &goodbyes)
{
    std::set<dns_name> tombstones;
    for (const auto &[owner, bucket] : goodbyes)
        for (const auto &rec : bucket)
            if (const auto *ptr = std::get_if<record_ptr>(&rec))
                tombstones.insert(ptr->ptr_name);
    return tombstones;
}

}

#endif

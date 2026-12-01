#ifndef HPP_GUARD_MDNSPP_DETAIL_SPAN_RECORDS_H
#define HPP_GUARD_MDNSPP_DETAIL_SPAN_RECORDS_H

#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <map>
#include <string>
#include <vector>
#include <variant>
#include <algorithm>
#include <string_view>

namespace mdnspp::detail {

using record_index = std::map<dns_name, std::vector<cached_record>>;

inline const std::string &owner_spelling(const mdns_record_variant &rec)
{
    return std::visit([](const auto &r) -> const std::string & { return r.name.str(); }, rec);
}

inline std::string_view target_spelling(const mdns_record_variant &rec)
{
    if (const auto *ptr = std::get_if<record_ptr>(&rec))
        return ptr->ptr_name.str();
    if (const auto *srv = std::get_if<record_srv>(&rec))
        return srv->srv_name.str();
    return {};
}

// Identity-equal records are one record: the longer lifetime wins, then the smaller spelling, so the pick does not
// depend on the order of the span.
inline bool outranks(const mdns_record_variant &lhs, const mdns_record_variant &rhs)
{
    if (extract_ttl(lhs) != extract_ttl(rhs))
        return extract_ttl(lhs) > extract_ttl(rhs);
    if (owner_spelling(lhs) != owner_spelling(rhs))
        return owner_spelling(lhs) < owner_spelling(rhs);
    return target_spelling(lhs) < target_spelling(rhs);
}

inline cached_record cached_from(const mdns_record_variant &rec)
{
    return cached_record{.entry = cache_entry{.record = rec,
                                               .origin = {},
                                               .cache_flush = extract_cache_flush(rec),
                                               .wire_ttl = extract_ttl(rec)}};
}

inline void admit(std::vector<cached_record> &bucket, const mdns_record_variant &rec)
{
    auto twin = std::ranges::find_if(bucket, [&](const cached_record &cached) {
        return record_identity_equal(cached.entry.record, rec);
    });
    if (twin == bucket.end())
        bucket.push_back(cached_from(rec));
    else if (outranks(rec, twin->entry.record))
        *twin = cached_from(rec);
}

}

#endif

#ifndef HPP_GUARD_MDNSPP_DETAIL_SPAN_LOOKUP_H
#define HPP_GUARD_MDNSPP_DETAIL_SPAN_LOOKUP_H

#include "mdnspp/detail/span_goodbyes.h"
#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <map>
#include <set>
#include <span>
#include <string>
#include <vector>
#include <variant>
#include <iterator>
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

inline record_index index_of(std::span<const mdns_record_variant> records, const goodbye_index &goodbyes)
{
    record_index index;
    for (const auto &rec : records)
        if (!is_goodbye(rec) && !is_cancelled(rec, goodbyes))
            admit(index[extract_name_type(rec).name], rec);
    return index;
}

class span_lookup
{
public:
    explicit span_lookup(std::span<const mdns_record_variant> records)
        : span_lookup(records, goodbyes_in(records))
    {
    }

    std::vector<cached_record> find(const dns_name &name, dns_type type) const
    {
        std::vector<cached_record> matches;
        if (auto bucket = m_index.find(name); bucket != m_index.end())
            std::ranges::copy_if(bucket->second, std::back_inserter(matches), [type](const cached_record &cached) {
                return record_type(cached.entry.record) == type;
            });
        return matches;
    }

    std::vector<dns_name> instances() const
    {
        std::vector<dns_name> names;
        for (const auto &[owner, bucket] : m_index)
            for (const auto &cached : bucket)
                note_instance(names, cached.entry.record);
        return sorted_by_spelling(std::move(names));
    }

private:
    record_index m_index;
    std::set<dns_name> m_tombstones;

    span_lookup(std::span<const mdns_record_variant> records, const goodbye_index &goodbyes)
        : m_index(index_of(records, goodbyes))
        , m_tombstones(tombstones_of(goodbyes))
    {
    }

    void note_instance(std::vector<dns_name> &names, const mdns_record_variant &rec) const
    {
        if (const auto *ptr = std::get_if<record_ptr>(&rec))
            names.push_back(ptr->ptr_name);
        else if (const auto *srv = std::get_if<record_srv>(&rec); srv && !m_tombstones.contains(srv->name))
            names.push_back(srv->name);
    }

    static std::vector<dns_name> sorted_by_spelling(std::vector<dns_name> names)
    {
        std::ranges::sort(names, [](const dns_name &lhs, const dns_name &rhs) {
            return lhs < rhs || (lhs == rhs && lhs.str() < rhs.str());
        });
        names.erase(std::ranges::unique(names).begin(), names.end());
        return names;
    }
};

}

#endif

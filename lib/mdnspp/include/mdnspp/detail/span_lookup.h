#ifndef HPP_GUARD_MDNSPP_DETAIL_SPAN_LOOKUP_H
#define HPP_GUARD_MDNSPP_DETAIL_SPAN_LOOKUP_H

#include "mdnspp/detail/span_records.h"
#include "mdnspp/detail/span_goodbyes.h"
#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/record_cache_slot.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"

#include <set>
#include <span>
#include <vector>
#include <cstddef>
#include <variant>
#include <algorithm>

namespace mdnspp::detail {

class span_lookup
{
public:
    span_lookup()
        : m_index()
        , m_goodbyes()
        , m_reads(0)
        , m_tombstones()
    {
    }

    explicit span_lookup(std::span<const mdns_record_variant> records)
        : span_lookup()
    {
        for (const auto &rec : records)
            add(rec);
    }

    bool add(const mdns_record_variant &rec)
    {
        ++m_reads;
        if (is_goodbye(rec))
            return retire(rec);
        return !is_cancelled(rec, m_goodbyes) && admit(m_index, rec);
    }

    std::vector<cached_record> find(const dns_name &name, dns_type type) const
    {
        auto [first, last] = m_index.equal_range(record_type_probe{name, type});
        std::vector<cached_record> matches;
        for (; first != last; ++first)
            matches.push_back(first->second);
        m_reads += matches.size();
        return matches;
    }

    std::vector<dns_name> instances() const
    {
        std::vector<dns_name> names;
        for (const auto &[key, cached] : m_index)
            note_instance(names, cached.entry.record);
        names = sorted_by_spelling(std::move(names));
        m_reads += names.size();
        return names;
    }

    bool names(const dns_name &owner, const dns_name &target) const
    {
        ++m_reads;
        return m_index.find(record_target_probe{owner, target}) != m_index.end();
    }

    bool has(const dns_name &name, dns_type type) const
    {
        ++m_reads;
        return m_index.find(record_type_probe{name, type}) != m_index.end();
    }

    bool tombstoned(const dns_name &instance) const
    {
        ++m_reads;
        return m_tombstones.contains(instance);
    }

    std::size_t reads() const noexcept { return m_reads; }

private:
    record_index m_index;
    goodbye_index m_goodbyes;
    mutable std::size_t m_reads;
    std::set<dns_name> m_tombstones;

    bool retire(const mdns_record_variant &goodbye)
    {
        if (const auto *ptr = std::get_if<record_ptr>(&goodbye))
            m_tombstones.insert(ptr->ptr_name);
        m_index.erase(goodbye);
        return m_goodbyes.insert(goodbye).second;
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

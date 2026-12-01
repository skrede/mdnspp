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
#include <iterator>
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

    void add(const mdns_record_variant &rec)
    {
        ++m_reads;
        if (is_goodbye(rec))
            retire(rec);
        else if (!is_cancelled(rec, m_goodbyes))
            admit(m_index[extract_name_type(rec).name], rec);
    }

    std::vector<cached_record> find(const dns_name &name, dns_type type) const
    {
        std::vector<cached_record> matches;
        if (auto bucket = m_index.find(name); bucket != m_index.end())
            std::ranges::copy_if(bucket->second, std::back_inserter(matches), [type](const cached_record &cached) {
                return record_type(cached.entry.record) == type;
            });
        m_reads += matches.size();
        return matches;
    }

    std::vector<dns_name> instances() const
    {
        std::vector<dns_name> names;
        for (const auto &[owner, bucket] : m_index)
            for (const auto &cached : bucket)
                note_instance(names, cached.entry.record);
        names = sorted_by_spelling(std::move(names));
        m_reads += names.size();
        return names;
    }

    bool names(const dns_name &owner, const dns_name &target) const
    {
        return holds(owner, [&target](const cached_record &cached) {
            const auto *ptr = std::get_if<record_ptr>(&cached.entry.record);
            return ptr && ptr->ptr_name == target;
        });
    }

    bool has(const dns_name &name, dns_type type) const
    {
        return holds(name, [type](const cached_record &cached) { return record_type(cached.entry.record) == type; });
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

    void retire(const mdns_record_variant &goodbye)
    {
        auto owner = extract_name_type(goodbye).name;
        m_goodbyes[owner].push_back(goodbye);
        if (const auto *ptr = std::get_if<record_ptr>(&goodbye))
            m_tombstones.insert(ptr->ptr_name);
        if (auto bucket = m_index.find(owner); bucket != m_index.end())
            std::erase_if(bucket->second, [&goodbye](const cached_record &cached) {
                return record_identity_equal(cached.entry.record, goodbye);
            });
    }

    template <typename Pred>
    bool holds(const dns_name &owner, Pred &&pred) const
    {
        ++m_reads;
        auto bucket = m_index.find(owner);
        return bucket != m_index.end() && std::ranges::any_of(bucket->second, pred);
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

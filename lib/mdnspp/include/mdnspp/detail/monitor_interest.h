#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_INTEREST_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_INTEREST_H

#include "mdnspp/detail/dns_name_text.h"

#include "mdnspp/dns_name.h"

#include <map>
#include <vector>
#include <cstddef>
#include <utility>
#include <optional>

namespace mdnspp::detail {

struct interest_entry
{
    explicit interest_entry(dns_name service)
        : type(std::move(service))
        , ptr_named(false)
    {
    }

    dns_name type;
    bool ptr_named;
};

// RFC 6763 section 4.3: the <Instance> portion may contain dots, which the presentation form escapes, so the
// name is split by label and not at every dot.
inline std::optional<dns_name> service_type_of(const dns_name &instance)
{
    auto labels = parse_presentation_labels(instance.str());
    if(!labels.has_value() || labels->size() < 2)
        return std::nullopt;
    labels->erase(labels->begin());
    return dns_name(make_canonical_presentation(*labels));
}

class monitor_interest
{
public:
    monitor_interest()
        : m_entries()
    {
    }

    void add(const dns_name &instance, const dns_name &type) { m_entries.try_emplace(instance, interest_entry{type}); }

    const interest_entry *find(const dns_name &instance) const
    {
        auto it = m_entries.find(instance);
        return it == m_entries.end() ? nullptr : &it->second;
    }

    void note_ptr(const dns_name &instance)
    {
        if(auto it = m_entries.find(instance); it != m_entries.end())
            it->second.ptr_named = true;
    }

    void erase(const dns_name &instance) { m_entries.erase(instance); }

    std::vector<dns_name> erase_type(const dns_name &type)
    {
        std::vector<dns_name> erased;
        std::erase_if(m_entries, [&](const auto &entry) {
            bool match = entry.second.type == type;
            if(match)
                erased.push_back(entry.first);
            return match;
        });
        return erased;
    }

    std::vector<dns_name> instances() const
    {
        std::vector<dns_name> names;
        for(const auto &[instance, entry] : m_entries)
            names.push_back(instance);
        return names;
    }

    std::size_t size() const noexcept { return m_entries.size(); }

private:
    std::map<dns_name, interest_entry> m_entries;
};

}

#endif

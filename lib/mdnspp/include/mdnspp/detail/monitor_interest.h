#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_INTEREST_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_INTEREST_H

#include "mdnspp/dns_name.h"

#include <map>
#include <vector>
#include <cstddef>
#include <utility>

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

    void forget_ptr(const dns_name &instance)
    {
        if(auto it = m_entries.find(instance); it != m_entries.end())
            it->second.ptr_named = false;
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
        names.reserve(m_entries.size());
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

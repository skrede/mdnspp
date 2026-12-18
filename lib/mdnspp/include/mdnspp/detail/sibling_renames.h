#ifndef HPP_GUARD_MDNSPP_DETAIL_SIBLING_RENAMES_H
#define HPP_GUARD_MDNSPP_DETAIL_SIBLING_RENAMES_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/owner_name.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"

#include <map>
#include <tuple>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <iterator>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

// The first answer for a contested name stays until the members that held the name moved on, then only while the group
// publishes the answer and none is back on the old name. An instance name is scoped to its options element; a hostname
// is shared by every element, so its scope is one value for the whole group.
class sibling_renames
{
    using key_type = std::tuple<std::size_t, conflict_owner, dns_name>;

    struct rename_entry
    {
        dns_name next;
        bool origin;
        std::vector<uint64_t> pending;
    };

public:
    sibling_renames()
        : m_renames()
    {
    }

    std::optional<dns_name> lookup(std::size_t element, conflict_owner owner, const dns_name &old) const
    {
        auto it = m_renames.find(key_of(element, owner, old));
        if(it == m_renames.end())
            return std::nullopt;
        return it->second.next;
    }

    dns_name settle(std::size_t element, conflict_owner owner, const dns_name &old, dns_name proposed,
                    std::vector<uint64_t> holding_old)
    {
        if(auto settled = lookup(element, owner, old); settled.has_value())
            return *settled;
        const std::size_t scope = std::get<0>(key_of(element, owner, old));
        const bool origin = !leads_to(scope, owner, old);
        std::erase_if(m_renames, [&](const auto &item)
        {
            return in_scope(item.first, scope, owner) && std::get<2>(item.first) == proposed;
        });
        for(auto &[key, entry] : m_renames)
        {
            if(in_scope(key, scope, owner) && entry.next == old)
                entry.next = proposed;
        }
        m_renames.emplace(key_of(element, owner, old), rename_entry{proposed, origin, std::move(holding_old)});
        return proposed;
    }

    template <typename Holders>
    void sweep(const Holders &holders)
    {
        for(auto it = m_renames.begin(); it != m_renames.end();)
            it = keeps(it->first, it->second, holders) ? std::next(it) : m_renames.erase(it);
    }

    void apply(std::size_t element, service_info &info) const
    {
        follow(element, conflict_owner::service_instance, info);
        if(owns_host(info))
            follow(element, conflict_owner::hostname, info);
    }

private:
    std::map<key_type, rename_entry> m_renames;

    static key_type key_of(std::size_t element, conflict_owner owner, const dns_name &old)
    {
        return {owner == conflict_owner::hostname ? std::size_t{0} : element, owner, old};
    }

    static bool in_scope(const key_type &key, std::size_t scope, conflict_owner owner)
    {
        return std::get<0>(key) == scope && std::get<1>(key) == owner;
    }

    bool leads_to(std::size_t scope, conflict_owner owner, const dns_name &name) const
    {
        return std::ranges::any_of(m_renames, [&](const auto &item)
        {
            return in_scope(item.first, scope, owner) && item.second.next == name;
        });
    }

    template <typename Holders>
    static bool keeps(const key_type &key, rename_entry &entry, const Holders &holders)
    {
        const auto &[scope, owner, old] = key;
        const std::vector<uint64_t> holding = holders(scope, owner, old);
        std::erase_if(entry.pending, [&](uint64_t id) { return std::ranges::find(holding, id) == holding.end(); });
        if(!entry.pending.empty())
            return true;
        return entry.origin && holding.empty() && !holders(scope, owner, entry.next).empty();
    }

    void follow(std::size_t element, conflict_owner owner, service_info &info) const
    {
        for(std::size_t hops = 0; hops <= m_renames.size(); ++hops)
        {
            auto next = lookup(element, owner, owner_name(info, owner));
            if(!next.has_value())
                return;
            owner_name(info, owner) = std::move(*next);
        }
    }
};

}

#endif

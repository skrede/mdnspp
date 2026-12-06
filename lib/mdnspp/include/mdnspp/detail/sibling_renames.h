#ifndef HPP_GUARD_MDNSPP_DETAIL_SIBLING_RENAMES_H
#define HPP_GUARD_MDNSPP_DETAIL_SIBLING_RENAMES_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/owner_name.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/service_info.h"

#include <map>
#include <tuple>
#include <cstddef>
#include <utility>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

// The first answer for a contested name is the group's answer while the group still uses it; returning to a name
// ends the rename away from it. An instance name is scoped to its options element; a hostname is shared by every
// element, so its scope is one value for the whole group.
class sibling_renames
{
    using key_type = std::tuple<std::size_t, conflict_owner, dns_name>;

    struct rename_entry
    {
        dns_name next;
        bool origin;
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

    dns_name settle(std::size_t element, conflict_owner owner, const dns_name &old, dns_name proposed)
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
        m_renames.emplace(key_of(element, owner, old), rename_entry{proposed, origin});
        return proposed;
    }

    template <typename Held>
    void sweep(const Held &held)
    {
        std::erase_if(m_renames, [&](const auto &item)
        {
            const auto &[scope, owner, old] = item.first;
            return !held(scope, owner, old) && (!item.second.origin || !held(scope, owner, item.second.next));
        });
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

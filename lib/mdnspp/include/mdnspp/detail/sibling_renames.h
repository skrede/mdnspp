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

namespace mdnspp::detail {

// The first answer for a contested name is the group's answer. An instance name is scoped to its options element;
// a hostname is shared by every element, so its scope is one value for the whole group.
class sibling_renames
{
    using key_type = std::tuple<std::size_t, conflict_owner, dns_name>;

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
        return it->second;
    }

    dns_name settle(std::size_t element, conflict_owner owner, const dns_name &old, dns_name proposed)
    {
        return m_renames.emplace(key_of(element, owner, old), std::move(proposed)).first->second;
    }

    void apply(std::size_t element, service_info &info) const
    {
        follow(element, conflict_owner::service_instance, info);
        if(owns_host(info))
            follow(element, conflict_owner::hostname, info);
    }

private:
    std::map<key_type, dns_name> m_renames;

    static key_type key_of(std::size_t element, conflict_owner owner, const dns_name &old)
    {
        return {owner == conflict_owner::hostname ? std::size_t{0} : element, owner, old};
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

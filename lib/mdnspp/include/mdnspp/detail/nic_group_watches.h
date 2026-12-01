#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_WATCHES_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_WATCHES_H

#include "mdnspp/detail/name_validation.h"

#include "mdnspp/dns_name.h"

#include <set>
#include <mutex>
#include <string_view>
#include <system_error>

namespace mdnspp::detail {

using watch_names = std::set<dns_name>;

class nic_group_watches
{
public:
    // A name is validated before the lock is taken, so a rejected name never reaches the set that is replayed into
    // every monitor built later.
    template <typename Slots>
    std::error_code add(std::string_view name, Slots &slots, std::mutex &mutex)
    {
        if(auto ec = validate_dns_name(name, 1))
            return ec;
        std::lock_guard lock(mutex);
        m_names.emplace(name);
        slots.for_each_monitor([name](auto &inst)
        {
            inst.watch(name);
        });
        return {};
    }

    template <typename Slots>
    std::error_code remove(std::string_view name, Slots &slots, std::mutex &mutex)
    {
        if(auto ec = validate_dns_name(name, 1))
            return ec;
        std::lock_guard lock(mutex);
        m_names.erase(dns_name(name));
        slots.for_each_monitor([name](auto &inst)
        {
            inst.unwatch(name);
        });
        return {};
    }

    const watch_names &names() const noexcept
    {
        return m_names;
    }

private:
    watch_names m_names;
};

}

#endif

#ifndef HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_WATCHES_H
#define HPP_GUARD_MDNSPP_DETAIL_NIC_GROUP_WATCHES_H

#include "mdnspp/detail/name_validation.h"

#include <mutex>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_set>

namespace mdnspp::detail {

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
        m_names.erase(std::string(name));
        slots.for_each_monitor([name](auto &inst)
        {
            inst.unwatch(name);
        });
        return {};
    }

    const std::unordered_set<std::string> &names() const noexcept
    {
        return m_names;
    }

private:
    std::unordered_set<std::string> m_names;
};

}

#endif

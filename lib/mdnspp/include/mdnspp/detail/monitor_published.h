#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_PUBLISHED_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_PUBLISHED_H

#include "mdnspp/dns_name.h"
#include "mdnspp/resolved_service.h"

#include <map>
#include <vector>
#include <utility>
#include <optional>

namespace mdnspp::detail {

struct published_instance
{
    dns_name service_type;
    resolved_service last_known;
    bool visible{false};
};

class monitor_published
{
public:
    monitor_published()
        : m_instances()
    {
    }

    published_instance *find(const dns_name &instance)
    {
        auto it = m_instances.find(instance);
        return it == m_instances.end() ? nullptr : &it->second;
    }

    const published_instance *find(const dns_name &instance) const
    {
        auto it = m_instances.find(instance);
        return it == m_instances.end() ? nullptr : &it->second;
    }

    void publish(const dns_name &instance, published_instance entry)
    {
        m_instances.insert_or_assign(instance, std::move(entry));
    }

    std::optional<published_instance> erase(const dns_name &instance)
    {
        auto it = m_instances.find(instance);
        if(it == m_instances.end())
            return std::nullopt;
        std::optional<published_instance> erased{std::move(it->second)};
        m_instances.erase(it);
        return erased;
    }

    const std::map<dns_name, published_instance> &entries() const noexcept { return m_instances; }

    std::vector<dns_name> instances_of(const dns_name &type) const
    {
        std::vector<dns_name> instances;
        for(const auto &[instance, entry] : m_instances)
        {
            if(entry.service_type == type)
                instances.push_back(instance);
        }
        return instances;
    }

    std::vector<resolved_service> visible_services() const
    {
        std::vector<resolved_service> services;
        for(const auto &[instance, entry] : m_instances)
        {
            if(entry.visible)
                services.push_back(entry.last_known);
        }
        return services;
    }

private:
    std::map<dns_name, published_instance> m_instances;
};

}

#endif

#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_LOOKUP_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_LOOKUP_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_access.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/record_cache.h"

#include <vector>
#include <variant>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

template <typename Clock>
class monitor_lookup
{
public:
    monitor_lookup(const record_cache<Clock> &cache, const monitor_schedule<Clock> &schedule)
        : m_cache(cache)
        , m_schedule(schedule)
    {
    }

    std::vector<cached_record> records(const dns_name &name, dns_type type) const
    {
        return record_cache_access<Clock>::lookup(m_cache, name, type);
    }

    bool contains(const mdns_record_variant &record) const
    {
        auto key = extract_name_type(record);
        return std::ranges::any_of(records(key.name, key.type), [&](const cached_record &cached) {
            return record_identity_equal(cached.entry.record, record);
        });
    }

    std::vector<dns_name> instances_under(const dns_name &type) const
    {
        std::vector<dns_name> instances;
        for(const auto &cached : records(type, dns_type::ptr))
        {
            if(const auto *ptr = std::get_if<record_ptr>(&cached.entry.record))
                instances.push_back(ptr->ptr_name);
        }
        return instances;
    }

    std::optional<dns_name> type_of(const dns_name &instance) const
    {
        for(const auto &type : m_schedule.watched_types())
        {
            auto instances = instances_under(type);
            if(std::ranges::find(instances, instance) != instances.end())
                return type;
        }
        return std::nullopt;
    }

    std::vector<dns_name> instances_targeting(const dns_name &host) const
    {
        std::vector<dns_name> targeting;
        for(const auto &type : m_schedule.watched_types())
        {
            for(const auto &instance : instances_under(type))
            {
                if(targets(instance, host) && std::ranges::find(targeting, instance) == targeting.end())
                    targeting.push_back(instance);
            }
        }
        return targeting;
    }

private:
    const record_cache<Clock> &m_cache;
    const monitor_schedule<Clock> &m_schedule;

    bool targets(const dns_name &instance, const dns_name &host) const
    {
        return std::ranges::any_of(records(instance, dns_type::srv), [&](const cached_record &cached) {
            const auto *srv = std::get_if<record_srv>(&cached.entry.record);
            return srv && srv->srv_name == host;
        });
    }
};

}

#endif

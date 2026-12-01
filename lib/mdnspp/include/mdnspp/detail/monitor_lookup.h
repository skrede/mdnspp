#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_LOOKUP_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_LOOKUP_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/record_identity.h"
#include "mdnspp/detail/monitor_interest.h"
#include "mdnspp/detail/monitor_schedule.h"
#include "mdnspp/detail/record_cache_slot.h"
#include "mdnspp/detail/record_cache_access.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/record_cache.h"

#include <map>
#include <vector>
#include <variant>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

using host_instances = std::map<dns_name, std::vector<dns_name>>;

template <typename Clock>
class monitor_lookup
{
public:
    monitor_lookup(const record_cache<Clock> &cache, const monitor_schedule<Clock> &schedule,
                   const monitor_interest &interest)
        : m_cache(cache)
        , m_schedule(schedule)
        , m_interest(interest)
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

    bool names(const dns_name &type, const dns_name &instance) const
    {
        auto instances = instances_under(type);
        return std::ranges::find(instances, instance) != instances.end();
    }

    std::optional<dns_name> type_of(const dns_name &instance) const
    {
        for(const auto &type : m_schedule.watched_types())
        {
            if(names(type, instance))
                return type;
        }
        return std::nullopt;
    }

    host_instances target_index() const
    {
        host_instances index;
        for(const auto &type : m_schedule.watched_types())
        {
            for(const auto &instance : instances_under(type))
                add_targets(index, instance);
        }
        for(const auto &instance : m_interest.instances())
            add_targets(index, instance);
        return index;
    }

private:
    const record_cache<Clock> &m_cache;
    const monitor_schedule<Clock> &m_schedule;
    const monitor_interest &m_interest;

    void add_targets(host_instances &index, const dns_name &instance) const
    {
        for(const auto &cached : records(instance, dns_type::srv))
        {
            const auto *srv = std::get_if<record_srv>(&cached.entry.record);
            if(!srv)
                continue;
            auto &instances = index[srv->srv_name];
            if(std::ranges::find(instances, instance) == instances.end())
                instances.push_back(instance);
        }
    }
};

}

#endif

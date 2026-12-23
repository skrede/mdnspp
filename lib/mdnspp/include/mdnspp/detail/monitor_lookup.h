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
#include <cstddef>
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
        , m_reads(0)
    {
    }

    std::size_t reads() const noexcept { return m_reads; }

    std::vector<cached_record> records(const dns_name &name, dns_type type) const
    {
        auto found = record_cache_access<Clock>::lookup(m_cache, name, type);
        m_reads += found.size();
        return found;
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
        auto owners = owners_of(instance, dns_type::ptr);
        return std::ranges::find(owners, type) != owners.end();
    }

    std::optional<dns_name> type_of(const dns_name &instance) const
    {
        auto owners = owners_of(instance, dns_type::ptr);
        for(const auto &type : m_schedule.watched_types())
        {
            if(std::ranges::find(owners, type) != owners.end())
                return type;
        }
        return std::nullopt;
    }

    bool watching(const dns_name &type) const { return m_schedule.watching(type); }

    std::vector<dns_name> instances_targeting(const dns_name &host) const
    {
        return owners_of(host, dns_type::srv);
    }

private:
    const record_cache<Clock> &m_cache;
    const monitor_schedule<Clock> &m_schedule;
    mutable std::size_t m_reads;

    std::vector<dns_name> owners_of(const dns_name &target, dns_type type) const
    {
        auto owners = record_cache_access<Clock>::owners_targeting(m_cache, target, type);
        m_reads += owners.size();
        return owners;
    }
};

}

#endif

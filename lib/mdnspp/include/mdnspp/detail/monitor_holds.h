#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_HOLDS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_HOLDS_H

#include "mdnspp/detail/monitor_lookup.h"
#include "mdnspp/detail/monitor_touched.h"
#include "mdnspp/detail/monitor_published.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"

#include <map>
#include <chrono>
#include <vector>
#include <cstddef>
#include <variant>
#include <algorithm>
#include <type_traits>

namespace mdnspp::detail {

template <typename Clock>
class monitor_holds
{
    using time_point = typename Clock::time_point;

    struct bridge
    {
        dns_name type;
        time_point until;
        std::vector<mdns_record_variant> records;
    };

public:
    monitor_holds()
        : m_entries()
    {
    }

    void hold(const dns_name &instance, const dns_name &type, time_point until, const mdns_record_variant &record)
    {
        auto [it, inserted] = m_entries.try_emplace(instance, bridge{type, until, {}});
        if(!inserted)
            it->second.until = (std::max)(it->second.until, until);
        it->second.records.push_back(record);
    }

    bool held(const dns_name &instance) const { return m_entries.contains(instance); }

    std::size_t size() const noexcept { return m_entries.size(); }

    // A hold bridges only what the eviction took, so it ends once every evicted record is cached again, or the PTR of
    // the instance's own service type expires or says goodbye uncached; a PTR of another owner never ends it.
    bool lift(const instance_touch &touch, const monitor_lookup<Clock> &lookup)
    {
        auto it = m_entries.find(touch.instance);
        if(it == m_entries.end())
            return false;
        auto cached = [&](const mdns_record_variant &record) { return lookup.contains(record); };
        if(!ptr_gone(it->second.type, touch, lookup) && !std::ranges::all_of(it->second.records, cached))
            return false;
        m_entries.erase(it);
        return true;
    }

    std::vector<dns_name> take_released(time_point now)
    {
        std::vector<dns_name> released;
        std::erase_if(m_entries, [&](const auto &entry) {
            bool due = now >= entry.second.until;
            if(due)
                released.push_back(entry.first);
            return due;
        });
        return released;
    }

    bool drop(const dns_name &instance) { return m_entries.erase(instance) > 0; }

    void hold_evicted(const std::vector<cache_entry> &evicted, const monitor_published &published, time_point now)
    {
        for(const auto &entry : evicted)
        {
            auto until = now + std::chrono::duration_cast<typename Clock::duration>(entry.ttl_remaining);
            for(const auto &instance : users_of(entry.record, published))
            {
                if(const auto *shown = published.find(instance))
                    hold(instance, shown->service_type, until, entry.record);
            }
        }
    }

private:
    std::map<dns_name, bridge> m_entries;

    static bool ptr_gone(const dns_name &type, const instance_touch &touch, const monitor_lookup<Clock> &lookup)
    {
        bool goodbye = std::ranges::count(touch.ptr_goodbye_owners, type) > 0;
        return std::ranges::count(touch.ptr_lost_owners, type) > 0 || (goodbye && !lookup.names(type, touch.instance));
    }

    static std::vector<dns_name> users_of(const mdns_record_variant &rec, const monitor_published &published)
    {
        return std::visit([&](const auto &r) -> std::vector<dns_name> {
            using record = std::remove_cvref_t<decltype(r)>;
            if constexpr(std::is_same_v<record, record_ptr>)
                return named(published, r.ptr_name);
            else if constexpr(std::is_same_v<record, record_srv> || std::is_same_v<record, record_txt>)
                return named(published, r.name);
            else if constexpr(std::is_same_v<record, record_a> || std::is_same_v<record, record_aaaa>)
                return on_host(published, r.name);
            else
                return {};
        }, rec);
    }

    static std::vector<dns_name> named(const monitor_published &published, const dns_name &instance)
    {
        if(published.find(instance))
            return {instance};
        return {};
    }

    static std::vector<dns_name> on_host(const monitor_published &published, const dns_name &host)
    {
        std::vector<dns_name> instances;
        for(const auto &[instance, entry] : published.entries())
        {
            if(entry.target == host)
                instances.push_back(instance);
        }
        return instances;
    }
};

}

#endif

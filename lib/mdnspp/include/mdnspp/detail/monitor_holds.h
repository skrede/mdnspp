#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_HOLDS_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_HOLDS_H

#include "mdnspp/detail/monitor_published.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"

#include <map>
#include <chrono>
#include <vector>
#include <variant>
#include <algorithm>
#include <type_traits>

namespace mdnspp::detail {

template <typename Clock>
class monitor_holds
{
    using time_point = typename Clock::time_point;

public:
    monitor_holds()
        : m_until()
    {
    }

    void hold(const dns_name &instance, time_point until)
    {
        auto [it, inserted] = m_until.try_emplace(instance, until);
        if(!inserted)
            it->second = (std::max)(it->second, until);
    }

    bool held(const dns_name &instance, time_point now) const
    {
        auto it = m_until.find(instance);
        return it != m_until.end() && now < it->second;
    }

    std::vector<dns_name> take_released(time_point now)
    {
        std::vector<dns_name> released;
        std::erase_if(m_until, [&](const auto &entry) {
            bool due = now >= entry.second;
            if(due)
                released.push_back(entry.first);
            return due;
        });
        return released;
    }

    bool drop(const dns_name &instance) { return m_until.erase(instance) > 0; }

    void hold_evicted(const std::vector<cache_entry> &evicted, const monitor_published &published, time_point now)
    {
        for(const auto &entry : evicted)
        {
            auto until = now + std::chrono::duration_cast<typename Clock::duration>(entry.ttl_remaining);
            for(const auto &instance : users_of(entry.record, published))
                hold(instance, until);
        }
    }

private:
    std::map<dns_name, time_point> m_until;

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
            if(entry.last_known.hostname == host)
                instances.push_back(instance);
        }
        return instances;
    }
};

}

#endif

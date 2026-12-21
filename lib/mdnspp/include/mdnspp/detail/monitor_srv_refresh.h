#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_SRV_REFRESH_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_SRV_REFRESH_H

#include "mdnspp/detail/ttl_refresh.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/mdns_options.h"

#include <chrono>
#include <random>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <iterator>
#include <optional>
#include <algorithm>
#include <unordered_map>

namespace mdnspp::detail {

// Cache maintenance of SRV records (RFC 6762 section 5.2): one schedule per instance; each passed fire point asks
// for the instance once.
template <typename Clock>
class monitor_srv_refresh
{
    using time_point = typename Clock::time_point;

public:
    monitor_srv_refresh()
        : m_schedules()
    {
    }

    void rebuild(const dns_name &instance, uint32_t wire_ttl, const mdns_options &opts, std::mt19937 &rng)
    {
        m_schedules[instance] = make_refresh_schedule<Clock>(wire_ttl, opts, Clock::now(), rng);
    }

    // The SRV an instance has in the cache when its type's watch starts is refreshed from its arrival.
    void adopt(const dns_name &instance, const std::vector<cache_entry> &srvs, const mdns_options &opts,
               std::mt19937 &rng)
    {
        auto cached = std::ranges::find_if(srvs, [](const cache_entry &entry) { return !entry.goodbye; });
        if(cached == srvs.end() || m_schedules.contains(instance))
            return;
        auto now = Clock::now();
        auto arrived = arrival_of<Clock>(cached->wire_ttl, cached->ttl_remaining, now);
        auto schedule = make_refresh_schedule<Clock>(cached->wire_ttl, opts, arrived, rng);
        skip_passed(schedule, now);
        if(has_pending(schedule))
            m_schedules.emplace(instance, std::move(schedule));
    }

    void drop(const dns_name &instance) { m_schedules.erase(instance); }

    std::optional<time_point> earliest() const
    {
        std::optional<time_point> first;
        for(const auto &[instance, schedule] : m_schedules)
        {
            if(has_pending(schedule) && (!first || schedule.fire_at[schedule.next_idx] < *first))
                first = schedule.fire_at[schedule.next_idx];
        }
        return first;
    }

    // One name per passed fire point; exhausted schedules are pruned until a fresh record rebuilds them.
    std::vector<dns_name> take_due(time_point now)
    {
        std::vector<dns_name> due;
        for(auto it = m_schedules.begin(); it != m_schedules.end();)
        {
            auto &[instance, schedule] = *it;
            for(; has_pending(schedule) && schedule.fire_at[schedule.next_idx] <= now; ++schedule.next_idx)
                due.push_back(instance);
            it = has_pending(schedule) ? std::next(it) : m_schedules.erase(it);
        }
        return due;
    }

    std::size_t size() const noexcept { return m_schedules.size(); }

private:
    std::unordered_map<dns_name, ttl_refresh_schedule<Clock>> m_schedules;
};

}

#endif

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

// Cache maintenance of SRV records (RFC 6762 section 5.2): one schedule per instance; the fire points passed by a tick
// go out as one query, and an instance is asked for at most once a second.
template <typename Clock>
class monitor_srv_refresh
{
    using time_point = typename Clock::time_point;

public:
    monitor_srv_refresh()
        : m_schedules()
        , m_last_query()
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
            if(!has_pending(schedule))
                continue;
            auto due_at = (std::max)(schedule.fire_at[schedule.next_idx], floor_of(instance));
            if(!first || due_at < *first)
                first = due_at;
        }
        return first;
    }

    // The last query of an instance outlives its schedule, so a quick drop and rebuild cannot undercut the floor;
    // exhausted schedules are pruned until a fresh record rebuilds them.
    std::vector<dns_name> take_due(time_point now)
    {
        std::erase_if(m_last_query, [now](const auto &last) { return last.second + std::chrono::seconds{1} <= now; });
        std::vector<dns_name> due;
        for(auto it = m_schedules.begin(); it != m_schedules.end();)
        {
            auto &[instance, schedule] = *it;
            if(floor_of(instance) <= now && consume(schedule, now))
            {
                due.push_back(instance);
                m_last_query[instance] = now;
            }
            it = has_pending(schedule) ? std::next(it) : m_schedules.erase(it);
        }
        return due;
    }

    std::size_t size() const noexcept { return m_schedules.size(); }

private:
    std::unordered_map<dns_name, ttl_refresh_schedule<Clock>> m_schedules;
    std::unordered_map<dns_name, time_point> m_last_query;

    time_point floor_of(const dns_name &instance) const
    {
        auto last = m_last_query.find(instance);
        return last == m_last_query.end() ? (time_point::min)() : last->second + std::chrono::seconds{1};
    }

    static bool consume(ttl_refresh_schedule<Clock> &schedule, time_point now)
    {
        bool taken = false;
        for(; has_pending(schedule) && schedule.fire_at[schedule.next_idx] <= now; ++schedule.next_idx)
            taken = true;
        return taken;
    }
};

}

#endif

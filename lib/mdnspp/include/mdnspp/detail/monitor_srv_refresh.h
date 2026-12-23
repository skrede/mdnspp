#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_SRV_REFRESH_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_SRV_REFRESH_H

#include "mdnspp/detail/ttl_refresh.h"
#include "mdnspp/detail/record_cache_slot.h"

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

    // The SRV an instance has in the cache when its tracking starts is refreshed from its arrival. One that a cache flush
    // superseded is skipped (RFC 6762 section 10.2).
    bool adopt(const dns_name &instance, const std::vector<cached_record> &srvs, const mdns_options &opts,
               std::mt19937 &rng)
    {
        auto cached = std::ranges::find_if(srvs, [](const cached_record &srv)
        {
            return !srv.entry.goodbye && !srv.flush_pending;
        });
        if(cached == srvs.end() || scheduled(instance))
            return false;
        auto now = Clock::now();
        auto arrived = arrival_of<Clock>(cached->entry.wire_ttl, cached->entry.ttl_remaining, now);
        auto schedule = make_refresh_schedule<Clock>(cached->entry.wire_ttl, opts, arrived, rng);
        skip_passed(schedule, now);
        m_schedules.emplace(instance, std::move(schedule));
        return true;
    }

    bool scheduled(const dns_name &instance) const { return m_schedules.contains(instance); }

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

    // The last query of an instance outlives its schedule, so a quick drop and rebuild cannot undercut the floor.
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
            it = retained(schedule, now) ? std::next(it) : m_schedules.erase(it);
        }
        return due;
    }

    std::size_t size() const noexcept
    {
        auto pending = [](const auto &item) { return has_pending(item.second); };
        return static_cast<std::size_t>(std::ranges::count_if(m_schedules, pending));
    }

private:
    std::unordered_map<dns_name, ttl_refresh_schedule<Clock>> m_schedules;
    std::unordered_map<dns_name, time_point> m_last_query;

    time_point floor_of(const dns_name &instance) const
    {
        auto last = m_last_query.find(instance);
        return last == m_last_query.end() ? (time_point::min)() : last->second + std::chrono::seconds{1};
    }
};

}

#endif

#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_SCHEDULE_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_SCHEDULE_H

#include "mdnspp/detail/ttl_refresh.h"
#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/monitor_ptr_refresh.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/record_cache.h"
#include "mdnspp/monitor_options.h"

#include <chrono>
#include <random>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <algorithm>
#include <unordered_map>

namespace mdnspp::detail {

// Per-name backoff (RFC 6762 section 5.2): every watch keeps its own deadline, so one watch's fire
// point or a TTL-refresh fire point never triggers a premature query for another name.
template <typename Clock>
class monitor_schedule
{
    using time_point = typename Clock::time_point;

    struct watched_type_state
    {
        detail::query_backoff_state backoff;
        typename Clock::time_point next_query_at;

        watched_type_state()
            : backoff()
            , next_query_at()
        {
        }
    };

public:
    monitor_schedule()
        : m_watches()
        , m_refresh_schedules()
        , m_ptr_refresh()
    {
    }

    template <typename Delay>
    bool add_watch(dns_name type, Delay &&first_delay)
    {
        auto [it, inserted] = m_watches.try_emplace(std::move(type));
        if(inserted)
            it->second.next_query_at = Clock::now() + first_delay();
        return inserted;
    }

    bool watching(const dns_name &type) const { return m_watches.contains(type); }

    void remove_watch(const dns_name &type)
    {
        m_watches.erase(type);
        m_ptr_refresh.drop_type(type);
    }

    std::vector<dns_name> watched_types() const
    {
        std::vector<dns_name> types;
        types.reserve(m_watches.size());
        for(const auto &[type, state] : m_watches)
            types.push_back(type);
        std::ranges::sort(types);
        return types;
    }

    // The first query is measured from start, not from watch().
    template <typename Delay>
    void reseed_first_queries(Delay &&first_delay)
    {
        auto now = Clock::now();
        for(auto &[svc_type, ws] : m_watches)
        {
            if(ws.backoff.first)
                ws.next_query_at = now + first_delay();
        }
    }

    // The monitor wakes at least once a second to sweep expired records, even when a query or refresh is due later.
    time_point next_wakeup(monitor_mode mode, time_point now) const
    {
        time_point next = now + std::chrono::seconds{1};
        if(mode == monitor_mode::discover)
        {
            for(const auto &[svc_type, ws] : m_watches)
                keep_earliest(next, ws.next_query_at);
        }
        if(refreshes(mode))
        {
            for(const auto &[key, sched] : m_refresh_schedules)
            {
                if(sched.next_idx < sched.fire_at.size())
                    keep_earliest(next, sched.fire_at[sched.next_idx]);
            }
            if(auto ptr_due = m_ptr_refresh.earliest())
                keep_earliest(next, *ptr_due);
        }
        return next;
    }

    std::vector<dns_name> take_due_watches(monitor_mode mode, time_point now, const mdns_options &opts)
    {
        std::vector<dns_name> due;
        if(mode != monitor_mode::discover)
            return due;
        for(auto &[svc_type, ws] : m_watches)
        {
            if(ws.next_query_at > now)
                continue;
            auto interval = detail::advance_backoff(ws.backoff, opts);
            ws.next_query_at = now + interval;
            due.push_back(svc_type);
        }
        return due;
    }

    // One name per passed fire point; exhausted schedules are pruned until a fresh record rebuilds them.
    std::vector<dns_name> take_due_refreshes(monitor_mode mode, time_point now)
    {
        std::vector<dns_name> due;
        if(!refreshes(mode))
            return due;
        for(auto it = m_refresh_schedules.begin(); it != m_refresh_schedules.end();)
        {
            auto &[key, sched] = *it;
            while(sched.next_idx < sched.fire_at.size() && sched.fire_at[sched.next_idx] <= now)
            {
                due.push_back(key.name);
                ++sched.next_idx;
            }
            if(sched.next_idx >= sched.fire_at.size())
                it = m_refresh_schedules.erase(it);
            else
                ++it;
        }
        return due;
    }

    std::vector<due_ptr_refresh> take_due_ptr_refreshes(monitor_mode mode, time_point now)
    {
        return refreshes(mode) ? m_ptr_refresh.take_due(now) : std::vector<due_ptr_refresh>{};
    }

    void rebuild_refresh(const record_name_type &key, uint32_t wire_ttl, const mdns_options &opts,
                         std::mt19937 &rng)
    {
        auto inserted_at = Clock::now();
        m_refresh_schedules[key] = make_refresh_schedule<Clock>(wire_ttl, opts, inserted_at, rng);
    }

    void drop_refresh(const record_name_type &key) { m_refresh_schedules.erase(key); }

    // Only a watched type has a local client with an active interest (RFC 6762 section 5.2).
    bool rebuild_ptr_refresh(const dns_name &type, const dns_name &instance, uint32_t wire_ttl,
                             const mdns_options &opts, std::mt19937 &rng)
    {
        if(!watching(type))
            return false;
        m_ptr_refresh.rebuild(type, instance, wire_ttl, opts, rng);
        return true;
    }

    monitor_ptr_refresh<Clock> &ptr_refresh() noexcept { return m_ptr_refresh; }

    std::size_t refresh_count() const noexcept { return m_refresh_schedules.size(); }

    static bool refreshes(monitor_mode mode) noexcept
    {
        return mode == monitor_mode::discover || mode == monitor_mode::ttl_refresh;
    }

private:
    std::unordered_map<dns_name, watched_type_state> m_watches;
    std::unordered_map<record_name_type, ttl_refresh_schedule<Clock>, record_name_type_hash> m_refresh_schedules;
    monitor_ptr_refresh<Clock> m_ptr_refresh;

    static void keep_earliest(time_point &next, time_point candidate)
    {
        if(candidate < next)
            next = candidate;
    }
};

}

#endif

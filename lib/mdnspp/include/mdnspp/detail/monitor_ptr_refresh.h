#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_PTR_REFRESH_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_PTR_REFRESH_H

#include "mdnspp/detail/ttl_refresh.h"
#include "mdnspp/detail/record_cache_slot.h"

#include "mdnspp/records.h"
#include "mdnspp/dns_name.h"
#include "mdnspp/cache_entry.h"
#include "mdnspp/mdns_options.h"

#include <map>
#include <chrono>
#include <random>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <variant>
#include <iterator>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

struct due_ptr_refresh
{
    dns_name type;
    std::vector<dns_name> instances;
};

// Cache maintenance of PTR records (RFC 6762 section 5.2): one schedule per instance, grouped by service type
// because one answered query for the type renews every PTR of it.
template <typename Clock>
class monitor_ptr_refresh
{
    using time_point = typename Clock::time_point;

    struct entry
    {
        ttl_refresh_schedule<Clock> schedule;
        time_point half_life;

        entry(ttl_refresh_schedule<Clock> fire_points, time_point halfway)
            : schedule(std::move(fire_points))
            , half_life(halfway)
        {
        }

        time_point next() const
        {
            return has_pending(schedule) ? schedule.fire_at[schedule.next_idx] : (time_point::max)();
        }
    };

    using instance_map = std::map<dns_name, entry>;

public:
    monitor_ptr_refresh()
        : m_types()
        , m_last_query()
    {
    }

    void rebuild(const dns_name &type, const dns_name &instance, uint32_t wire_ttl, const mdns_options &opts,
                 std::mt19937 &rng)
    {
        drop(instance);
        add(type, instance, wire_ttl, Clock::now(), opts, rng);
    }

    // The PTRs a type has in the cache when its watch starts. A fire point that passed before the watch is due at once,
    // so a PTR close to its expiry is still asked for.
    void adopt(const dns_name &type, const std::vector<cached_record> &ptrs, const mdns_options &opts, std::mt19937 &rng)
    {
        auto now = Clock::now();
        for(const auto &item : ptrs)
        {
            const cache_entry &cached = item.entry;
            const auto *ptr = std::get_if<record_ptr>(&cached.record);
            if(!ptr || cached.goodbye || scheduled(ptr->ptr_name))
                continue;
            add(type, ptr->ptr_name, cached.wire_ttl, arrival_of<Clock>(cached.wire_ttl, cached.ttl_remaining, now),
                opts, rng);
        }
    }

    bool scheduled(const dns_name &type, const dns_name &instance) const
    {
        auto group = m_types.find(type);
        return group != m_types.end() && group->second.contains(instance);
    }

    void drop(const dns_name &instance)
    {
        for(auto &group : m_types)
            group.second.erase(instance);
        std::erase_if(m_types, [](const auto &group) { return group.second.empty(); });
    }

    // The last query of a type outlives its schedules, so a quick unwatch and rewatch cannot undercut the floor.
    void drop_type(const dns_name &type) { m_types.erase(type); }

    void note_query(const dns_name &type, time_point now) { m_last_query[type] = now; }

    time_point floor_of(const dns_name &type) const
    {
        auto last = m_last_query.find(type);
        return last == m_last_query.end() ? (time_point::min)() : last->second + std::chrono::seconds{1};
    }

    std::optional<time_point> earliest() const
    {
        std::optional<time_point> first;
        for(const auto &[type, instances] : m_types)
        {
            auto next = next_of(instances);
            auto due_at = (std::max)(next, floor_of(type));
            if(next != (time_point::max)() && (!first || due_at < *first))
                first = due_at;
        }
        return first;
    }

    // A type is asked for at most once a second (RFC 6762 section 5.2); fire points within a second of a due one go out
    // in the same query, and a point not yet due is taken early only once half of its record's lifetime has passed.
    std::vector<due_ptr_refresh> take_due(time_point now)
    {
        std::erase_if(m_last_query, [now](const auto &last) { return last.second + std::chrono::seconds{1} <= now; });
        std::vector<due_ptr_refresh> taken;
        for(auto &[type, instances] : m_types)
        {
            if(!due(instances, now) || floor_of(type) > now)
                continue;
            taken.push_back({type, take_group(instances, now)});
            note_query(type, now);
        }
        std::erase_if(m_types, [](const auto &group) { return group.second.empty(); });
        return taken;
    }

    std::size_t size() const noexcept
    {
        std::size_t count = 0;
        for(const auto &group : m_types)
            for(const auto &item : group.second)
                count += static_cast<std::size_t>(has_pending(item.second.schedule));
        return count;
    }

private:
    std::map<dns_name, instance_map> m_types;
    std::map<dns_name, time_point> m_last_query;

    void add(const dns_name &type, const dns_name &instance, uint32_t wire_ttl, time_point arrived,
             const mdns_options &opts, std::mt19937 &rng)
    {
        auto schedule = make_refresh_schedule<Clock>(wire_ttl, opts, arrived, rng);
        if(!has_pending(schedule))
            return;
        auto lifetime = std::chrono::duration_cast<typename Clock::duration>(std::chrono::seconds{wire_ttl});
        m_types[type].emplace(instance, entry{std::move(schedule), arrived + lifetime / 2});
    }

    bool scheduled(const dns_name &instance) const
    {
        return std::ranges::any_of(m_types, [&](const auto &group) { return group.second.contains(instance); });
    }

    static time_point next_of(const instance_map &instances)
    {
        auto soonest = (time_point::max)();
        for(const auto &item : instances)
            soonest = (std::min)(soonest, item.second.next());
        return soonest;
    }

    static bool due(const instance_map &instances, time_point now)
    {
        return std::ranges::any_of(instances, [now](const auto &item) { return item.second.next() <= now; });
    }

    static std::vector<dns_name> take_group(instance_map &instances, time_point now)
    {
        std::vector<dns_name> names;
        for(auto it = instances.begin(); it != instances.end();)
        {
            auto limit = now >= it->second.half_life ? now + std::chrono::seconds{1} : now;
            if(consume(it->second.schedule, limit))
                names.push_back(it->first);
            it = retained(it->second.schedule, now) ? std::next(it) : instances.erase(it);
        }
        return names;
    }
};

}

#endif

#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_PTR_REFRESH_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_PTR_REFRESH_H

#include "mdnspp/detail/ttl_refresh.h"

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

        time_point next() const { return schedule.fire_at[schedule.next_idx]; }
    };

    using instance_map = std::map<dns_name, entry>;

public:
    monitor_ptr_refresh()
        : m_types()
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
    void adopt(const dns_name &type, const std::vector<cache_entry> &ptrs, const mdns_options &opts, std::mt19937 &rng)
    {
        auto now = Clock::now();
        for(const auto &cached : ptrs)
        {
            const auto *ptr = std::get_if<record_ptr>(&cached.record);
            if(!ptr || cached.goodbye || scheduled(ptr->ptr_name))
                continue;
            auto age = std::chrono::seconds{cached.wire_ttl} - cached.ttl_remaining;
            auto arrived = now - std::chrono::duration_cast<typename Clock::duration>(age);
            add(type, ptr->ptr_name, cached.wire_ttl, arrived, opts, rng);
        }
    }

    void drop(const dns_name &instance)
    {
        for(auto &group : m_types)
            group.second.erase(instance);
        std::erase_if(m_types, [](const auto &group) { return group.second.empty(); });
    }

    void drop_type(const dns_name &type) { m_types.erase(type); }

    std::optional<time_point> earliest() const
    {
        std::optional<time_point> first;
        for(const auto &group : m_types)
        {
            for(const auto &item : group.second)
            {
                if(!first || item.second.next() < *first)
                    first = item.second.next();
            }
        }
        return first;
    }

    // Fire points within a second of a due one go out in the same query, which keeps the refreshes of a type a second
    // apart unless a TTL is below four seconds; a point not yet due is taken early only once half of its record's
    // lifetime has passed (RFC 6762 section 5.2).
    std::vector<due_ptr_refresh> take_due(time_point now)
    {
        std::vector<due_ptr_refresh> taken;
        for(auto &group : m_types)
        {
            if(due(group.second, now))
                taken.push_back({group.first, take_group(group.second, now)});
        }
        std::erase_if(m_types, [](const auto &group) { return group.second.empty(); });
        return taken;
    }

    std::size_t size() const noexcept
    {
        std::size_t count = 0;
        for(const auto &group : m_types)
            count += group.second.size();
        return count;
    }

private:
    std::map<dns_name, instance_map> m_types;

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
            it = has_pending(it->second.schedule) ? std::next(it) : instances.erase(it);
        }
        return names;
    }

    static bool consume(ttl_refresh_schedule<Clock> &schedule, time_point limit)
    {
        bool taken = false;
        for(; has_pending(schedule) && schedule.fire_at[schedule.next_idx] <= limit; ++schedule.next_idx)
            taken = true;
        return taken;
    }
};

}

#endif

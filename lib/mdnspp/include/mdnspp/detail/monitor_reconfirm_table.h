#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONFIRM_TABLE_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONFIRM_TABLE_H

#include "mdnspp/detail/query_backoff.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"

#include <map>
#include <chrono>
#include <vector>
#include <utility>
#include <algorithm>

namespace mdnspp::detail {

template <typename Clock>
class monitor_reconfirm_table
{
    using time_point = typename Clock::time_point;

    struct entry
    {
        dns_name type;
        query_backoff_state backoff;
        time_point next_query;
        time_point deadline;
    };

public:
    monitor_reconfirm_table()
        : m_entries()
        , m_spacing(fixed_spacing())
    {
    }

    void start(const dns_name &instance, const dns_name &type, time_point now)
    {
        m_entries.try_emplace(instance, entry{type, query_backoff_state{}, now, now + std::chrono::seconds(10)});
    }

    void cancel(const dns_name &instance) { m_entries.erase(instance); }

    void cancel_type(const dns_name &type)
    {
        std::erase_if(m_entries, [&](const auto &item) { return item.second.type == type; });
    }

    bool active(const dns_name &instance) const { return m_entries.contains(instance); }

    std::vector<dns_name> disputed(const dns_name &type) const
    {
        std::vector<dns_name> instances;
        for(const auto &[instance, item] : m_entries)
        {
            if(item.type == type)
                instances.push_back(instance);
        }
        return instances;
    }

    std::vector<dns_name> take_due_queries(time_point now)
    {
        std::vector<dns_name> types;
        for(auto &[instance, item] : m_entries)
        {
            if(item.next_query > now || now >= item.deadline)
                continue;
            if(std::ranges::find(types, item.type) == types.end())
                types.push_back(item.type);
            item.next_query = now + advance_backoff(item.backoff, m_spacing);
        }
        return types;
    }

    std::vector<std::pair<dns_name, dns_name>> take_failed(time_point now)
    {
        std::vector<std::pair<dns_name, dns_name>> failed;
        std::erase_if(m_entries, [&](const auto &item)
        {
            if(now < item.second.deadline)
                return false;
            failed.emplace_back(item.first, item.second.type);
            return true;
        });
        return failed;
    }

private:
    std::map<dns_name, entry> m_entries;
    mdns_options m_spacing;

    // RFC 6762 section 10.4: "it MUST issue two or more queries for the resource record in dispute. If no response is
    // received within ten seconds, then, even though its TTL may indicate that it is not yet due to expire, that record
    // SHOULD be promptly flushed from the cache." The RFC is silent on spacing and the user's initial_interval could
    // push the second query past the deadline, so the spacing is fixed.
    static mdns_options fixed_spacing()
    {
        mdns_options spacing;
        spacing.initial_interval = std::chrono::seconds(1);
        spacing.backoff_multiplier = 2.0;
        spacing.max_interval = std::chrono::seconds(10);
        return spacing;
    }
};

}

#endif

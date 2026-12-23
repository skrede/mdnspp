#ifndef HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONFIRM_TABLE_H
#define HPP_GUARD_MDNSPP_DETAIL_MONITOR_RECONFIRM_TABLE_H

#include "mdnspp/detail/dns_enums.h"
#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/follow_up_needs.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"

#include <map>
#include <chrono>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

namespace mdnspp::detail {

struct reconfirm_failure
{
    dns_name instance;
    dns_name type;
    dns_type kind;
};

template <typename Clock>
class monitor_reconfirm_table
{
    using time_point = typename Clock::time_point;

    struct entry
    {
        dns_name type;
        dns_type kind;
        query_backoff_state backoff;
        time_point next_query;
        time_point deadline;
    };

public:
    monitor_reconfirm_table()
        : m_entries()
        , m_spacing(fixed_query_spacing())
    {
    }

    void start(const dns_name &instance, const dns_name &type, dns_type kind, time_point now)
    {
        m_entries.try_emplace(instance,
                              entry{type, kind, query_backoff_state{}, now, now + std::chrono::seconds(10)});
    }

    bool pending(const dns_name &instance) const
    {
        auto it = m_entries.find(instance);
        return it != m_entries.end() && it->second.kind == dns_type::srv;
    }

    std::size_t size() const noexcept { return m_entries.size(); }

    void cancel(const dns_name &instance) { m_entries.erase(instance); }

    void cancel_type(const dns_name &type)
    {
        std::erase_if(m_entries, [&](const auto &item) { return item.second.type == type; });
    }

    std::vector<dns_name> disputed(const dns_name &type) const
    {
        std::vector<dns_name> instances;
        for(const auto &[instance, item] : m_entries)
        {
            if(item.type == type && item.kind == dns_type::ptr)
                instances.push_back(instance);
        }
        return instances;
    }

    // A question the caller is not ready to send stays due, without spending a query of its backoff.
    template <typename Ready>
    std::vector<question_key> take_due_queries(time_point now, Ready &&ready)
    {
        std::vector<question_key> questions;
        for(auto &[instance, item] : m_entries)
        {
            if(item.next_query > now || now >= item.deadline)
                continue;
            question_key question{item.kind == dns_type::srv ? instance : item.type, item.kind};
            if(!ready(question))
                continue;
            if(std::ranges::find(questions, question) == questions.end())
                questions.push_back(std::move(question));
            item.next_query = now + advance_backoff(item.backoff, m_spacing);
        }
        return questions;
    }

    std::vector<reconfirm_failure> take_failed(time_point now)
    {
        std::vector<reconfirm_failure> failed;
        std::erase_if(m_entries, [&](const auto &item)
        {
            if(now < item.second.deadline)
                return false;
            failed.push_back({item.first, item.second.type, item.second.kind});
            return true;
        });
        return failed;
    }

private:
    std::map<dns_name, entry> m_entries;
    // RFC 6762 section 10.4: "it MUST issue two or more queries for the resource record in dispute. If no response is
    // received within ten seconds, then, even though its TTL may indicate that it is not yet due to expire, that record
    // SHOULD be promptly flushed from the cache." The RFC is silent on spacing and the user's initial_interval could
    // push the second query past the deadline, so the spacing is fixed.
    mdns_options m_spacing;
};

}

#endif

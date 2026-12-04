#ifndef HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_TABLE_H
#define HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_TABLE_H

#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/follow_up_needs.h"
#include "mdnspp/detail/follow_up_backlog.h"
#include "mdnspp/detail/follow_up_instance.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"

#include <map>
#include <string>
#include <vector>
#include <cstddef>
#include <iterator>
#include <optional>

namespace mdnspp::detail {

inline constexpr std::size_t follow_up_capacity = 256;
// Library choice: a quarter of the live questions, as the record cache's per-origin cap is a quarter of its total.
inline constexpr std::size_t follow_up_origin_share = 64;

struct follow_up_due
{
    std::vector<question_key> questions;
    std::vector<dns_name> given_up;
};

template <typename Clock>
class follow_up_table
{
    using time_point = typename Clock::time_point;
    using instance_type = follow_up_instance<Clock>;

public:
    follow_up_table()
        : m_instances()
        , m_dues(follow_up_capacity, follow_up_origin_share)
        , m_backlog(follow_up_capacity)
        , m_spacing(fixed_query_spacing())
    {
    }

    void plan(const dns_name &instance, const dns_name &type, const std::string &origin,
              const std::vector<question_key> &needs, time_point first_due)
    {
        auto &item = m_instances.try_emplace(instance, type, origin).first->second;
        item.retain(needs, m_dues);
        m_backlog.retain(instance, needs);
        for(const auto &need : needs)
            admit(instance, item, need, first_due);
        if(unused(instance, item))
            m_instances.erase(instance);
    }

    void forget(const dns_name &instance)
    {
        if(auto found = m_instances.find(instance); found != m_instances.end())
        {
            found->second.clear(m_dues);
            m_instances.erase(found);
        }
        m_backlog.forget(instance);
    }

    void forget_type(const dns_name &type)
    {
        std::erase_if(m_instances, [&](auto &item) {
            if(item.second.type() != type)
                return false;
            item.second.clear(m_dues);
            m_backlog.forget(item.first);
            return true;
        });
    }

    // RFC 6762 section 5.2: "the interval between the first two queries MUST be at least one second, the intervals
    // between successive queries MUST increase by at least a factor of two". A retired question stays recorded so a
    // repeated PTR cannot re-arm it; questions the cap held back are promoted, oldest first, as slots free.
    template <typename Satisfied>
    follow_up_due take_due(time_point now, time_point first_due, Satisfied &&satisfied)
    {
        follow_up_due result;
        for(auto it = m_instances.begin(); it != m_instances.end();)
        {
            bool retired = it->second.sweep(now, m_spacing, satisfied, m_dues, result.questions);
            if(retired && !m_backlog.holds(it->first) && it->second.spent())
                result.given_up.push_back(it->first);
            it = unused(it->first, it->second) ? m_instances.erase(it) : std::next(it);
        }
        promote(first_due, satisfied);
        return result;
    }

    // A possible promotion is due now; the clock's epoch stands for a point always in the past.
    std::optional<time_point> next_due() const
    {
        if(m_backlog.any_eligible([this](const std::string &origin) { return m_dues.admits(origin); }))
            return time_point{};
        if(m_dues.empty())
            return std::nullopt;
        return m_dues.first();
    }

    std::size_t size() const noexcept
    {
        std::size_t total = m_backlog.size();
        for(const auto &[instance, item] : m_instances)
            total += item.size();
        return total;
    }

    std::size_t pending() const noexcept { return m_dues.size(); }

private:
    std::map<dns_name, instance_type> m_instances;
    typename instance_type::due_index m_dues;
    follow_up_backlog m_backlog;
    mdns_options m_spacing;

    void admit(const dns_name &instance, instance_type &item, const question_key &need, time_point first_due)
    {
        if(item.contains(need) || m_backlog.contains(instance, need, item.origin()))
            return;
        if(m_dues.admits(item.origin()))
            item.add(need, first_due, m_dues);
        else
            m_backlog.add(instance, need, item.origin(),
                          [this](const kept_question &shed) { release_unused(shed.instance); });
    }

    void release_unused(const dns_name &instance)
    {
        if(auto found = m_instances.find(instance); found != m_instances.end() && unused(instance, found->second))
            m_instances.erase(found);
    }

    bool unused(const dns_name &instance, const instance_type &item) const
    {
        return item.empty() && !m_backlog.holds(instance);
    }

    template <typename Satisfied>
    void promote(time_point first_due, Satisfied &satisfied)
    {
        auto admits = [this](const std::string &origin) { return m_dues.admits(origin); };
        while(auto next = m_backlog.pop_oldest(admits))
        {
            auto found = m_instances.find(next->instance);
            if(!satisfied(next->question))
                found->second.add(next->question, first_due, m_dues);
            else if(unused(found->first, found->second))
                m_instances.erase(found);
        }
    }
};

}

#endif

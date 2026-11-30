#ifndef HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_TABLE_H
#define HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_TABLE_H

#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/follow_up_needs.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"

#include <map>
#include <vector>
#include <compare>
#include <cstddef>
#include <utility>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

inline constexpr std::size_t follow_up_sends = 4;
inline constexpr std::size_t follow_up_capacity = 256;

template <typename Clock>
class follow_up_table
{
    using time_point = typename Clock::time_point;

    struct entry_key
    {
        dns_name instance;
        question_key question;

        bool operator==(const entry_key &other) const = default;
        std::weak_ordering operator<=>(const entry_key &other) const = default;
    };

    struct entry
    {
        dns_name type;
        query_backoff_state backoff;
        time_point due;
        std::size_t sends;
        bool exhausted;
    };

public:
    follow_up_table()
        : m_entries()
        , m_given_up()
        , m_spacing(fixed_query_spacing())
    {
    }

    void plan(const dns_name &instance, const dns_name &type, const std::vector<question_key> &needs,
              time_point first_due)
    {
        std::erase_if(m_entries, [&](const auto &item) {
            return item.first.instance == instance && std::ranges::find(needs, item.first.question) == needs.end();
        });
        for(const auto &need : needs)
        {
            if(m_entries.size() < follow_up_capacity)
                m_entries.try_emplace(entry_key{instance, need}, entry{type, {}, first_due, 0, false});
        }
    }

    void forget(const dns_name &instance)
    {
        std::erase_if(m_entries, [&](const auto &item) { return item.first.instance == instance; });
    }

    void forget_type(const dns_name &type)
    {
        std::erase_if(m_entries, [&](const auto &item) { return item.second.type == type; });
    }

    // RFC 6762 section 5.2: "the interval between the first two queries MUST be at least one second, the intervals
    // between successive queries MUST increase by at least a factor of two". A key whose record arrived is erased
    // instead of asked; a key that has used all its sends is kept, exhausted, so a repeated PTR cannot re-arm it.
    template <typename Satisfied>
    std::vector<question_key> take_due(time_point now, Satisfied &&satisfied)
    {
        std::vector<question_key> due;
        for(auto it = m_entries.begin(); it != m_entries.end();)
        {
            auto &[key, item] = *it;
            if(item.exhausted || item.due > now)
                ++it;
            else if(satisfied(key.question))
                it = m_entries.erase(it);
            else
            {
                send(key.question, item, now, due);
                if(item.exhausted)
                    note_exhausted(key.instance);
                ++it;
            }
        }
        return due;
    }

    std::vector<dns_name> take_given_up() { return std::exchange(m_given_up, {}); }

    std::optional<time_point> next_due() const
    {
        std::optional<time_point> next;
        for(const auto &[key, item] : m_entries)
        {
            if(!item.exhausted && (!next || item.due < *next))
                next = item.due;
        }
        return next;
    }

    std::size_t size() const noexcept { return m_entries.size(); }

private:
    std::map<entry_key, entry> m_entries;
    std::vector<dns_name> m_given_up;
    mdns_options m_spacing;

    void note_exhausted(const dns_name &instance)
    {
        auto spent = [&](const auto &item) { return item.first.instance != instance || item.second.exhausted; };
        if(std::ranges::all_of(m_entries, spent) && std::ranges::find(m_given_up, instance) == m_given_up.end())
            m_given_up.push_back(instance);
    }

    void send(const question_key &question, entry &item, time_point now, std::vector<question_key> &due) const
    {
        if(item.sends == follow_up_sends)
        {
            item.exhausted = true;
            return;
        }
        ++item.sends;
        item.due = now + advance_backoff(item.backoff, m_spacing);
        if(std::ranges::find(due, question) == due.end())
            due.push_back(question);
    }
};

}

#endif

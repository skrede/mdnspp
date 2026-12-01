#ifndef HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_BACKLOG_H
#define HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_BACKLOG_H

#include "mdnspp/detail/follow_up_needs.h"

#include "mdnspp/dns_name.h"

#include <map>
#include <vector>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <algorithm>

namespace mdnspp::detail {

struct kept_question
{
    dns_name instance;
    question_key question;

    bool operator==(const kept_question &other) const = default;
    std::weak_ordering operator<=>(const kept_question &other) const = default;
};

class follow_up_backlog
{
public:
    explicit follow_up_backlog(std::size_t capacity)
        : m_kept()
        , m_capacity(capacity)
        , m_next(0)
    {
    }

    bool contains(const dns_name &instance, const question_key &question) const
    {
        return m_kept.contains(kept_question{instance, question});
    }

    bool holds(const dns_name &instance) const
    {
        auto first = m_kept.lower_bound(first_of(instance));
        return first != m_kept.end() && first->first.instance == instance;
    }

    std::size_t size() const noexcept { return m_kept.size(); }

    bool add(const dns_name &instance, const question_key &question)
    {
        if(m_kept.size() >= m_capacity)
            return false;
        m_kept.emplace(kept_question{instance, question}, m_next++);
        return true;
    }

    void retain(const dns_name &instance, const std::vector<question_key> &needs)
    {
        auto it = m_kept.lower_bound(first_of(instance));
        while(it != m_kept.end() && it->first.instance == instance)
            it = std::ranges::find(needs, it->first.question) == needs.end() ? m_kept.erase(it) : std::next(it);
    }

    void forget(const dns_name &instance) { retain(instance, {}); }

    // At most capacity questions are kept, so the scan for the oldest is bounded.
    std::optional<kept_question> pop_oldest()
    {
        if(m_kept.empty())
            return std::nullopt;
        auto oldest = std::ranges::min_element(m_kept, {}, [](const auto &kept) { return kept.second; });
        kept_question item = oldest->first;
        m_kept.erase(oldest);
        return item;
    }

private:
    std::map<kept_question, uint64_t> m_kept;
    std::size_t m_capacity;
    uint64_t m_next;

    static kept_question first_of(const dns_name &instance) { return kept_question{instance, question_key{}}; }
};

}

#endif

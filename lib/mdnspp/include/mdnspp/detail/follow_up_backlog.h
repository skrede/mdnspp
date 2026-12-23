#ifndef HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_BACKLOG_H
#define HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_BACKLOG_H

#include "mdnspp/detail/origin_quota.h"
#include "mdnspp/detail/follow_up_needs.h"

#include "mdnspp/dns_name.h"

#include <map>
#include <ranges>
#include <string>
#include <vector>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <algorithm>
#include <functional>

namespace mdnspp::detail {

struct kept_question
{
    dns_name instance;
    question_key question;
    std::string origin;

    std::weak_ordering operator<=>(const kept_question &other) const = default;
};

class follow_up_backlog
{
public:
    explicit follow_up_backlog(std::size_t capacity)
        : m_kept()
        , m_held()
        , m_capacity(capacity)
        , m_next(0)
    {
    }

    bool contains(const dns_name &instance, const question_key &question, const std::string &origin) const
    {
        return m_kept.contains(kept_question{instance, question, origin});
    }

    bool holds(const dns_name &instance) const
    {
        auto first = m_kept.lower_bound(first_of(instance));
        return first != m_kept.end() && first->first.instance == instance;
    }

    std::size_t size() const noexcept { return m_kept.size(); }

    template <typename Eligible>
    bool any_eligible(Eligible &&eligible) const
    {
        return std::ranges::any_of(m_held, [&](const auto &held) { return eligible(held.first); });
    }

    // A full list sheds the youngest question of the sender holding the most, when that is another sender holding
    // more than the new question's sender; the shed question is reported through on_shed.
    template <typename Shed>
    bool add(const dns_name &instance, const question_key &question, const std::string &origin, Shed &&on_shed)
    {
        if(m_kept.size() >= m_capacity)
        {
            auto heaviest = largest_origin(m_held, origin);
            if(heaviest == origin)
                return false;
            auto shed = take([&](const std::string &held) { return held == heaviest; }, std::ranges::greater{});
            if(!shed)
                return false;
            on_shed(*shed);
        }
        m_kept.emplace(kept_question{instance, question, origin}, m_next++);
        ++m_held[origin];
        return true;
    }

    void retain(const dns_name &instance, const std::vector<question_key> &needs)
    {
        auto it = m_kept.lower_bound(first_of(instance));
        while(it != m_kept.end() && it->first.instance == instance)
            it = std::ranges::find(needs, it->first.question) == needs.end() ? erase(it) : std::next(it);
    }

    void forget(const dns_name &instance) { retain(instance, {}); }

    template <typename Eligible>
    std::optional<kept_question> pop_oldest(Eligible &&eligible)
    {
        return take(eligible, std::ranges::less{});
    }

private:
    std::map<kept_question, uint64_t> m_kept;
    origin_counts m_held;
    std::size_t m_capacity;
    uint64_t m_next;

    static kept_question first_of(const dns_name &instance) { return kept_question{instance, question_key{}, {}}; }

    // At most capacity questions are kept, so the scan is bounded.
    template <typename Eligible, typename Order>
    std::optional<kept_question> take(Eligible &&eligible, Order order)
    {
        auto candidates = m_kept | std::views::filter([&](const auto &kept) { return eligible(kept.first.origin); });
        auto best = std::ranges::min_element(candidates, order, [](const auto &kept) { return kept.second; });
        if(best == candidates.end())
            return std::nullopt;
        kept_question item = best->first;
        erase(best.base());
        return item;
    }

    std::map<kept_question, uint64_t>::iterator erase(std::map<kept_question, uint64_t>::iterator it)
    {
        if(--m_held[it->first.origin] == 0)
            m_held.erase(it->first.origin);
        return m_kept.erase(it);
    }
};

}

#endif

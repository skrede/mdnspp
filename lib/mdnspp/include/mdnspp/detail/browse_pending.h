#ifndef HPP_GUARD_MDNSPP_DETAIL_BROWSE_PENDING_H
#define HPP_GUARD_MDNSPP_DETAIL_BROWSE_PENDING_H

#include "mdnspp/detail/follow_up_needs.h"

#include "mdnspp/dns_name.h"

#include <map>
#include <vector>
#include <cstddef>
#include <utility>

namespace mdnspp::detail {

using question_counts = std::map<question_key, std::size_t>;

class pending_questions
{
public:
    pending_questions()
        : m_counts()
        , m_held()
    {
    }

    const question_counts &counts() const noexcept { return m_counts; }

    void clear()
    {
        m_counts.clear();
        m_held.clear();
    }

    void hold(const dns_name &instance, std::vector<question_key> needs)
    {
        release(instance);
        for(const auto &key : needs)
            ++m_counts[key];
        m_held.emplace(instance, std::move(needs));
    }

    void release(const dns_name &instance)
    {
        auto held = m_held.find(instance);
        if(held == m_held.end())
            return;
        for(const auto &key : held->second)
        {
            if(--m_counts.find(key)->second == 0)
                m_counts.erase(key);
        }
        m_held.erase(held);
    }

private:
    question_counts m_counts;
    std::map<dns_name, std::vector<question_key>> m_held;
};

}

#endif

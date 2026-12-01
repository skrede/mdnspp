#ifndef HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_INSTANCE_H
#define HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_INSTANCE_H

#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/follow_up_needs.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"

#include <map>
#include <set>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

namespace mdnspp::detail {

inline constexpr std::size_t follow_up_sends = 4;

template <typename Clock>
class follow_up_instance
{
    using time_point = typename Clock::time_point;

    struct entry
    {
        query_backoff_state backoff;
        time_point due;
        std::size_t sends;
        bool retired;
    };

public:
    using due_index = std::multiset<time_point>;

    explicit follow_up_instance(dns_name type)
        : m_questions()
        , m_type(std::move(type))
    {
    }

    const dns_name &type() const noexcept { return m_type; }

    bool contains(const question_key &question) const { return m_questions.contains(question); }

    bool empty() const noexcept { return m_questions.empty(); }

    std::size_t size() const noexcept { return m_questions.size(); }

    bool spent() const
    {
        return std::ranges::all_of(m_questions, [](const auto &question) { return question.second.retired; });
    }

    void add(const question_key &question, time_point due, due_index &dues)
    {
        m_questions.emplace(question, entry{{}, due, 0, false});
        dues.insert(due);
    }

    void retain(const std::vector<question_key> &needs, due_index &dues)
    {
        std::erase_if(m_questions, [&](const auto &question) {
            if(std::ranges::find(needs, question.first) != needs.end())
                return false;
            release(question.second, dues);
            return true;
        });
    }

    void clear(due_index &dues)
    {
        for(const auto &question : m_questions)
            release(question.second, dues);
        m_questions.clear();
    }

    // Returns whether a question retired in this call.
    template <typename Satisfied>
    bool sweep(time_point now, const mdns_options &spacing, Satisfied &satisfied, due_index &dues,
               std::vector<question_key> &asked)
    {
        bool retired = false;
        for(auto it = m_questions.begin(); it != m_questions.end();)
        {
            auto &[question, state] = *it;
            if(state.retired || state.due > now)
                ++it;
            else if(satisfied(question))
            {
                release(state, dues);
                it = m_questions.erase(it);
            }
            else
            {
                retired |= ask(question, state, now, spacing, dues, asked);
                ++it;
            }
        }
        return retired;
    }

private:
    std::map<question_key, entry> m_questions;
    dns_name m_type;

    static void release(const entry &state, due_index &dues)
    {
        if(!state.retired)
            dues.erase(dues.find(state.due));
    }

    static bool ask(const question_key &question, entry &state, time_point now, const mdns_options &spacing,
                    due_index &dues, std::vector<question_key> &asked)
    {
        release(state, dues);
        if(state.sends == follow_up_sends)
        {
            state.retired = true;
            return true;
        }
        ++state.sends;
        state.due = now + advance_backoff(state.backoff, spacing);
        dues.insert(state.due);
        if(std::ranges::find(asked, question) == asked.end())
            asked.push_back(question);
        return false;
    }
};

}

#endif

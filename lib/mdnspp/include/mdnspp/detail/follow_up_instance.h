#ifndef HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_INSTANCE_H
#define HPP_GUARD_MDNSPP_DETAIL_FOLLOW_UP_INSTANCE_H

#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/follow_up_dues.h"
#include "mdnspp/detail/follow_up_needs.h"

#include "mdnspp/dns_name.h"
#include "mdnspp/mdns_options.h"

#include <map>
#include <string>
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
    using due_index = follow_up_dues<Clock>;

    follow_up_instance(dns_name type, std::string origin)
        : m_questions()
        , m_type(std::move(type))
        , m_origin(std::move(origin))
    {
    }

    const dns_name &type() const noexcept { return m_type; }

    const std::string &origin() const noexcept { return m_origin; }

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
        dues.insert(due, m_origin);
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
    std::string m_origin;

    void release(const entry &state, due_index &dues) const
    {
        if(!state.retired)
            dues.erase(state.due, m_origin);
    }

    bool ask(const question_key &question, entry &state, time_point now, const mdns_options &spacing, due_index &dues,
             std::vector<question_key> &asked) const
    {
        release(state, dues);
        if(state.sends == follow_up_sends)
        {
            state.retired = true;
            return true;
        }
        ++state.sends;
        state.due = now + advance_backoff(state.backoff, spacing);
        dues.insert(state.due, m_origin);
        if(std::ranges::find(asked, question) == asked.end())
            asked.push_back(question);
        return false;
    }
};

}

#endif

#ifndef HPP_GUARD_MDNSPP_FUZZ_TC_ACCUMULATE_MODEL_H
#define HPP_GUARD_MDNSPP_FUZZ_TC_ACCUMULATE_MODEL_H

#include "mdnspp/endpoint.h"

#include "mdnspp/detail/byte_order.h"
#include "mdnspp/detail/tc_accumulator.h"

#include <map>
#include <tuple>
#include <chrono>
#include <string>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <optional>
#include <algorithm>

namespace mdnspp::fuzz {

// Time moves only when the harness moves it, so the deadline and cap logic is reproducible from the fuzz input
// alone. The tick is nanoseconds, as on the supported steady clocks, so a wait converts exactly as in production.
struct fuzz_clock
{
    using rep = std::chrono::nanoseconds::rep;
    using period = std::chrono::nanoseconds::period;
    using duration = std::chrono::nanoseconds;
    using time_point = std::chrono::time_point<fuzz_clock>;
    static constexpr bool is_steady = true;

    static time_point now() noexcept { return time_point{duration{current_ns}}; }

    static inline rep current_ns{0};
};

class tc_model
{
public:
    using time_point = fuzz_clock::time_point;

    struct entry
    {
        time_point first;
        time_point earliest;
        uint64_t order;
    };

    static constexpr std::size_t capacity = 64;

    explicit tc_model(std::chrono::milliseconds cap)
        : m_cap(cap)
        , m_order(0)
        , m_entries()
    {
    }

    std::chrono::milliseconds cap() const noexcept { return m_cap; }

    bool bounded() const noexcept { return m_cap != std::chrono::milliseconds::max(); }

    bool empty() const noexcept { return m_entries.empty(); }

    bool pending(uint16_t index) const { return m_entries.contains(index); }

    const entry &at(uint16_t index) const { return m_entries.at(index); }

    time_point latest(uint16_t index) const { return m_entries.at(index).first + m_cap; }

    std::optional<time_point> smallest_latest() const
    {
        std::optional<time_point> smallest;
        for(const auto &[index, e] : m_entries)
        {
            if(!smallest.has_value() || latest(index) < *smallest)
                smallest = latest(index);
        }
        return smallest;
    }

    void opened(uint16_t index, time_point now, std::chrono::milliseconds wait)
    {
        m_entries.erase(index);
        if(m_entries.size() >= capacity)
            m_entries.erase(oldest());
        m_entries.emplace(index, entry{now, now + wait, m_order++});
    }

    void extended(uint16_t index, time_point now, std::chrono::milliseconds wait)
    {
        using std::chrono::milliseconds;
        auto &e = m_entries.at(index);
        auto elapsed = (std::max)(std::chrono::ceil<milliseconds>(now - e.first), milliseconds::zero());
        auto remaining = m_cap - elapsed;
        if(remaining > milliseconds::zero())
            e.earliest = (std::max)(e.earliest, now + (std::min)(wait, remaining));
    }

    void removed(uint16_t index) { m_entries.erase(index); }

    void cleared() { m_entries.clear(); }

private:
    std::chrono::milliseconds m_cap;
    uint64_t m_order;
    std::map<uint16_t, entry> m_entries;

    std::map<uint16_t, entry>::iterator oldest()
    {
        return std::ranges::min_element(m_entries, [](const auto &a, const auto &b)
        {
            return std::tie(a.second.first, a.second.order) < std::tie(b.second.first, b.second.order);
        });
    }
};

using tc_table = detail::tc_accumulator<fuzz_clock>;

struct tc_world
{
    tc_table table;
    tc_model model;

    explicit tc_world(std::chrono::milliseconds cap)
        : table()
        , model(cap)
    {
    }
};

inline constexpr uint16_t base_port = 5353;

inline void require(bool ok)
{
    if(!ok)
        std::abort();
}

inline endpoint source_of(uint16_t index)
{
    return endpoint{"10.0.0." + std::to_string(index), static_cast<uint16_t>(base_port + index)};
}

inline uint16_t index_of(const endpoint &source)
{
    return static_cast<uint16_t>(source.port - base_port);
}

inline void check_session(const detail::tc_session &session)
{
    auto query = session.query();
    require(query.size() >= 12 && detail::read_u16_be(query.data() + 4) == session.question_count());
    require(session.question_count() <= detail::tc_session::max_questions);
    require(session.known_answers().size() <= detail::tc_session::max_known_answers);
}

inline void check_deadlines(const tc_world &w)
{
    auto next = w.table.next_deadline();
    require(next.has_value() == !w.model.empty());
    if(next.has_value() && w.model.bounded())
        require(*next <= *w.model.smallest_latest());
}

inline void drain(tc_world &w, fuzz_clock::time_point at)
{
    for(const auto &[source, session] : w.table.take_expired(at))
    {
        auto index = index_of(source);
        require(w.model.pending(index) && w.model.at(index).earliest <= at);
        check_session(session);
        w.model.removed(index);
    }
}

inline void check_after_drain(const tc_world &w, fuzz_clock::time_point at)
{
    auto next = w.table.next_deadline();
    require(!next.has_value() || *next > at);
    if(w.model.bounded() && !w.model.empty())
        require(*w.model.smallest_latest() > at);
}

}

#endif

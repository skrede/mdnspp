#ifndef HPP_GUARD_MDNSPP_DETAIL_SERVER_PENDING_H
#define HPP_GUARD_MDNSPP_DETAIL_SERVER_PENDING_H

#include "mdnspp/detail/server_answer_plan.h"

#include <utility>
#include <optional>

namespace mdnspp::detail {

// Queries arriving while the multicast response delay is pending join one response (RFC 6762 section 6.4). The
// window plan waits for the random delay; the held plan holds RRsets that may not be multicast again yet. The probe
// flag is sticky for everything pending.
template <typename Clock>
struct pending_response
{
    using time_point = typename Clock::time_point;

    pending_response()
        : armed(false)
        , probe(false)
        , window_due()
        , plan()
        , held()
    {
    }

    bool armed;
    bool probe;
    time_point window_due;
    answer_plan plan;
    answer_plan held;

    // Without held RRsets the timer can only be the window's, whatever the clock says.
    bool window_elapsed(time_point now) const { return armed && (held.empty() || now >= window_due); }

    void open_window(time_point due)
    {
        armed = true;
        window_due = due;
    }

    void merge(const answer_plan &new_plan, bool probe_query)
    {
        plan.merge(new_plan);
        probe = probe || probe_query;
    }

    void hold(const answer_plan &new_plan, bool probe_query)
    {
        held.merge(new_plan);
        probe = probe || probe_query;
    }

    answer_plan close_window()
    {
        armed = false;
        return std::exchange(plan, answer_plan{});
    }

    void retain(const answer_plan &limited)
    {
        held = limited;
        if(!armed && held.empty())
            probe = false;
    }

    std::optional<time_point> next_due(std::optional<time_point> held_due) const
    {
        if(armed && (!held_due || window_due < *held_due))
            return window_due;
        return held_due;
    }

    void reset() { *this = pending_response{}; }
};

}

#endif

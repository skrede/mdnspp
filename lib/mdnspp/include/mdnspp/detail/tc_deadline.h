#ifndef HPP_GUARD_MDNSPP_DETAIL_TC_DEADLINE_H
#define HPP_GUARD_MDNSPP_DETAIL_TC_DEADLINE_H

#include <chrono>
#include <algorithm>

namespace mdnspp::detail {

// RFC 6762 section 7.2: "This opens the potential risk that a continuous stream of Known-Answer packets could,
// theoretically, prevent a responder from answering indefinitely." The cap measured from the first packet is a
// deliberate departure that bounds the delay. The cap is applied in whole milliseconds and never added to a
// time point, so any cap is safe; the wait is added to now, and option validation keeps it within
// option_duration_limit.
template <typename TimePoint>
TimePoint extended_deadline(TimePoint first, TimePoint deadline, TimePoint now, std::chrono::milliseconds wait,
                            std::chrono::milliseconds cap)
{
    using std::chrono::milliseconds;
    auto elapsed = (std::max)(std::chrono::ceil<milliseconds>(now - first), milliseconds::zero());
    auto remaining = cap - elapsed;
    if(remaining <= milliseconds::zero())
        return deadline;
    return (std::max)(deadline, now + (std::min)(wait, remaining));
}

}

#endif

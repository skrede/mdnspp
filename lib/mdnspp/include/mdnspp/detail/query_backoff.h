#ifndef HPP_GUARD_MDNSPP_DETAIL_QUERY_BACKOFF_H
#define HPP_GUARD_MDNSPP_DETAIL_QUERY_BACKOFF_H

#include "mdnspp/mdns_options.h"

#include <chrono>
#include <random>

namespace mdnspp::detail {

// RFC 6762 §5.2 exponential query backoff.
struct query_backoff_state
{
    std::chrono::milliseconds current_interval;
    bool first;

    query_backoff_state()
        : current_interval()
        , first(true)
    {
    }

    query_backoff_state(std::chrono::milliseconds interval, bool is_first)
        : current_interval(interval)
        , first(is_first)
    {
    }
};

inline std::chrono::milliseconds
advance_backoff(query_backoff_state &s, const mdns_options &opts) noexcept
{
    if(s.first)
    {
        s.first = false;
        s.current_interval = opts.initial_interval;
        return s.current_interval;
    }

    // Floating point, so that a fractional multiplier is not truncated (1.5 x 1000 ms is 1500 ms, not 1000 ms).
    auto next_fp = static_cast<double>(s.current_interval.count()) * opts.backoff_multiplier;
    if(!(next_fp < static_cast<double>(opts.max_interval.count())))
        s.current_interval = opts.max_interval;
    else
        s.current_interval = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::duration<double, std::milli>(next_fp));
    return s.current_interval;
}

// RFC 6762 section 5.2: the first query waits a random 20-120 ms by default.
inline std::chrono::milliseconds initial_query_delay(std::mt19937 &rng, const mdns_options &opts)
{
    using std::chrono::milliseconds;
    std::uniform_int_distribution<milliseconds::rep> dist(opts.response_delay_min.count(),
                                                          opts.response_delay_max.count());
    return milliseconds(dist(rng));
}

inline mdns_options fixed_query_spacing()
{
    mdns_options spacing;
    spacing.initial_interval = std::chrono::seconds(1);
    spacing.backoff_multiplier = 2.0;
    spacing.max_interval = std::chrono::seconds(10);
    return spacing;
}

}

#endif

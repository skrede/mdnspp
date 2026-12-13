#ifndef HPP_GUARD_MDNSPP_DETAIL_MDNS_OPTIONS_VALIDATION_H
#define HPP_GUARD_MDNSPP_DETAIL_MDNS_OPTIONS_VALIDATION_H

#include "mdnspp/policy.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/mdns_options.h"

#include <chrono>
#include <limits>
#include <cstddef>
#include <algorithm>
#include <type_traits>
#include <system_error>

namespace mdnspp::detail {

// A wait is added to a clock reading; one hour keeps that sum far inside the range of a 64-bit nanosecond clock.
inline constexpr std::chrono::milliseconds option_duration_limit{std::chrono::hours(1)};

// RFC 1035 section 4.1: the 12-octet header plus the smallest question, the root name with a type and a class.
inline constexpr std::size_t min_query_payload = 17;

template <typename Duration>
bool duration_in_range(Duration value, std::type_identity_t<Duration> low, std::type_identity_t<Duration> high) noexcept
{
    return value >= low && value <= high;
}

inline bool invalid_timing_ranges(const mdns_options &opts) noexcept
{
    using std::chrono::milliseconds;
    constexpr milliseconds zero = milliseconds::zero();
    return !duration_in_range(opts.response_delay_max, zero, option_duration_limit)
        || !duration_in_range(opts.response_delay_min, zero, opts.response_delay_max)
        || !duration_in_range(opts.tc_wait_cap, zero, option_duration_limit)
        || !duration_in_range(opts.tc_wait_max, zero, opts.tc_wait_cap)
        || !duration_in_range(opts.tc_wait_min, zero, opts.tc_wait_max)
        || !duration_in_range(opts.tc_continuation_delay, std::chrono::microseconds::zero(), option_duration_limit)
        || !duration_in_range(opts.qu_response_window, milliseconds{1}, option_duration_limit);
}

inline bool invalid_backoff(const mdns_options &opts) noexcept
{
    using std::chrono::milliseconds;
    const double multiplier = opts.backoff_multiplier;
    return !duration_in_range(opts.max_interval, milliseconds{1}, option_duration_limit)
        || !duration_in_range(opts.initial_interval, milliseconds{1}, opts.max_interval)
        || !(multiplier >= 1.0 && multiplier <= (std::numeric_limits<double>::max)());
}

inline bool invalid_fraction(double fraction) noexcept
{
    return !(fraction > 0.0 && fraction < 1.0);
}

inline bool invalid_suppression_fractions(const mdns_options &opts) noexcept
{
    return invalid_fraction(opts.ka_suppression_fraction) || invalid_fraction(opts.tc_suppression_fraction);
}

inline bool invalid_refresh_thresholds(const mdns_options &opts) noexcept
{
    const auto &thresholds = opts.ttl_refresh_thresholds;
    const double jitter = opts.refresh_jitter_pct;
    auto not_ascending = [](double earlier, double later) { return !(earlier < later); };
    return std::ranges::any_of(thresholds, invalid_fraction)
        || std::ranges::adjacent_find(thresholds, not_ascending) != thresholds.end() || !(jitter >= 0.0 && jitter < 1.0)
        || (!thresholds.empty() && !(thresholds.back() + jitter < 1.0));
}

inline bool invalid_limits(const mdns_options &opts) noexcept
{
    const std::size_t payload = opts.max_query_payload;
    return !(payload >= min_query_payload && payload <= max_udp_payload) || opts.receive_ttl_minimum > 255;
}

inline std::error_code validate_mdns_options(const mdns_options &opts) noexcept
{
    if(invalid_timing_ranges(opts) || invalid_backoff(opts) || invalid_suppression_fractions(opts)
       || invalid_refresh_thresholds(opts) || invalid_limits(opts))
        return make_error_code(mdns_error::invalid_argument);
    return {};
}

}

#endif

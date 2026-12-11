#include "mdnspp/cache_entry.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/service_options.h"

#include "mdnspp/detail/ttl_refresh.h"
#include "mdnspp/detail/query_backoff.h"
#include "mdnspp/detail/monitor_queries.h"
#include "mdnspp/detail/server_known_answer.h"
#include "mdnspp/detail/mdns_options_validation.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <limits>
#include <random>
#include <cstdint>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace std::chrono_literals;

namespace {

std::chrono::milliseconds step_from(std::chrono::milliseconds current, double multiplier)
{
    mdns_options opts;
    opts.backoff_multiplier = multiplier;
    query_backoff_state state{current, false};
    return advance_backoff(state, opts);
}

cache_entry entry_with_remaining(uint32_t wire_ttl, std::chrono::nanoseconds remaining)
{
    cache_entry entry;
    entry.wire_ttl = wire_ttl;
    entry.ttl_remaining = remaining;
    return entry;
}

}

TEST_CASE("the largest accepted backoff multiplier saturates at max_interval", "[validation][backoff]")
{
    mdns_options opts;
    opts.backoff_multiplier = std::numeric_limits<double>::max();
    REQUIRE_FALSE(validate_mdns_options(opts));

    query_backoff_state state{};
    CHECK(advance_backoff(state, opts) == opts.initial_interval);
    CHECK(advance_backoff(state, opts) == opts.max_interval);
    CHECK(advance_backoff(state, opts) == opts.max_interval);
}

TEST_CASE("a backoff product at or past max_interval gives max_interval, below it the exact product",
          "[validation][backoff]")
{
    const mdns_options defaults;
    CHECK(step_from(defaults.max_interval, std::numeric_limits<double>::max()) == defaults.max_interval);
    CHECK(step_from(defaults.max_interval, 1.0) == defaults.max_interval);
    CHECK(step_from(defaults.max_interval - 1ms, 1.0) == defaults.max_interval - 1ms);
    CHECK(step_from(defaults.max_interval / 2, 2.0) == defaults.max_interval);
    CHECK(step_from(1000ms, 1.0) == 1000ms);
    CHECK(step_from(1000ms, 1.5) == 1500ms);
}

TEST_CASE("a first-query delay above INT32_MAX milliseconds is drawn without truncation",
          "[validation][first_query_delay]")
{
    constexpr std::chrono::milliseconds wide{3'000'000'000};
    mdns_options opts;
    opts.response_delay_min = wide;
    opts.response_delay_max = wide;
    std::mt19937 rng{7};

    CHECK(initial_query_delay(rng, opts) == wide);
}

TEST_CASE("the default first-query delay stays within 20 to 120 ms", "[validation][first_query_delay]")
{
    const mdns_options opts;
    std::mt19937 rng{11};

    for(int32_t i = 0; i < 1000; ++i)
    {
        const std::chrono::milliseconds delay = initial_query_delay(rng, opts);
        REQUIRE(delay >= 20ms);
        REQUIRE(delay <= 120ms);
    }
}

TEST_CASE("a refresh schedule for a wire TTL of UINT32_MAX stays between its threshold and threshold plus jitter",
          "[validation][ttl_refresh]")
{
    mdns_options opts;
    opts.ttl_refresh_thresholds = {0.95};
    opts.refresh_jitter_pct = 0.04;
    REQUIRE_FALSE(validate_mdns_options(opts));
    const std::chrono::steady_clock::time_point inserted = std::chrono::steady_clock::now();
    const double wire_ns = static_cast<double>(std::numeric_limits<uint32_t>::max()) * 1e9;
    std::mt19937 rng{3};

    for(int32_t i = 0; i < 200; ++i)
    {
        const ttl_refresh_schedule<> sched =
            make_refresh_schedule(std::numeric_limits<uint32_t>::max(), opts, inserted, rng);
        REQUIRE(sched.fire_at.size() == 1);
        const double offset_ns = static_cast<double>((sched.fire_at[0] - inserted).count());
        REQUIRE(offset_ns >= wire_ns * 0.95 - 1.0);
        REQUIRE(offset_ns <= wire_ns * 0.99 + 1.0);
    }
}

TEST_CASE("a known-answer threshold for a wire TTL of UINT32_MAX scales without wrapping", "[validation][known_answer]")
{
    constexpr uint32_t wire = std::numeric_limits<uint32_t>::max();
    const std::chrono::nanoseconds full = std::chrono::seconds{wire};

    CHECK(above_suppression_threshold(entry_with_remaining(wire, full), 0.5));
    CHECK(above_suppression_threshold(entry_with_remaining(wire, full / 2 + 1s), 0.5));
    CHECK_FALSE(above_suppression_threshold(entry_with_remaining(wire, full / 2 - 1s), 0.5));
    CHECK_FALSE(above_suppression_threshold(entry_with_remaining(wire, 0ns), 0.5));
    CHECK(above_suppression_threshold(entry_with_remaining(wire, full), 0.99));
    CHECK_FALSE(above_suppression_threshold(entry_with_remaining(wire, full - full / 100 * 2), 0.99));
}

TEST_CASE("a service TTL of UINT32_MAX seconds gives a server known-answer threshold within the wire range",
          "[validation][known_answer]")
{
    constexpr uint32_t wire_cap = 0x7FFFFFFFu;
    service_options opts;
    opts.ptr_ttl = opts.srv_ttl = opts.txt_ttl = std::chrono::seconds{std::numeric_limits<uint32_t>::max()};
    opts.a_ttl = opts.aaaa_ttl = opts.fallback_record_ttl = opts.ptr_ttl;

    const ka_thresholds half = make_ka_thresholds(opts, 0.5);
    const ka_thresholds nearly_all = make_ka_thresholds(opts, 0.99);

    CHECK(half.ptr == wire_cap / 2);
    CHECK(half.enumeration == wire_cap / 2);
    CHECK(half.aaaa == wire_cap / 2);
    CHECK(nearly_all.srv == static_cast<uint32_t>(static_cast<double>(wire_cap) * 0.99));
    CHECK(nearly_all.txt < wire_cap);
    CHECK(nearly_all.txt > half.txt);
}

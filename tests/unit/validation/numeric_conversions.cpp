#include "mdnspp/mdns_options.h"

#include "mdnspp/detail/query_backoff.h"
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

#include "mdnspp/mdns_error.h"
#include "mdnspp/mdns_options.h"

#include "mdnspp/detail/mdns_options_validation.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <limits>
#include <vector>
#include <cstddef>
#include <utility>
#include <system_error>

using mdnspp::mdns_error;
using mdnspp::mdns_options;
using mdnspp::detail::validate_mdns_options;

namespace {

template <typename T>
concept has_max_known_answers = requires(T opts) { opts.max_known_answers; };

template <typename T>
concept has_record_ttl = requires(T opts) { opts.record_ttl; };

std::error_code validate_thresholds(std::vector<double> thresholds)
{
    mdns_options opts;
    opts.ttl_refresh_thresholds = std::move(thresholds);
    return validate_mdns_options(opts);
}

}

TEST_CASE("validate_mdns_options accepts the defaults", "[mdns_options][validate]")
{
    CHECK_FALSE(validate_mdns_options(mdns_options{}));
}

TEST_CASE("validate_mdns_options accepts an empty and a single ttl refresh threshold", "[mdns_options][validate]")
{
    CHECK_FALSE(validate_thresholds({}));
    CHECK_FALSE(validate_thresholds({0.5}));
}

TEST_CASE("validate_mdns_options rejects decreasing ttl refresh thresholds", "[mdns_options][validate]")
{
    CHECK(validate_thresholds({0.9, 0.8}) == std::errc::invalid_argument);
}

TEST_CASE("validate_mdns_options rejects equal ttl refresh thresholds", "[mdns_options][validate]")
{
    CHECK(validate_thresholds({0.8, 0.8}) == std::errc::invalid_argument);
}

TEST_CASE("validate_mdns_options rejects a zero and a negative qu_response_window", "[mdns_options][validate]")
{
    CHECK(validate_mdns_options(mdns_options{.qu_response_window = std::chrono::milliseconds{0}})
          == std::errc::invalid_argument);
    CHECK(validate_mdns_options(mdns_options{.qu_response_window = std::chrono::milliseconds{-1}})
          == std::errc::invalid_argument);
    CHECK(mdns_options{}.qu_response_window == std::chrono::seconds{2});
}

TEST_CASE("validate_mdns_options accepts a tc_wait_cap equal to tc_wait_max and rejects one below it",
          "[mdns_options][validate]")
{
    mdns_options opts;
    opts.tc_wait_cap = opts.tc_wait_max;
    CHECK_FALSE(validate_mdns_options(opts));

    opts.tc_wait_cap = opts.tc_wait_max - std::chrono::milliseconds{1};
    CHECK(validate_mdns_options(opts) == std::errc::invalid_argument);
}

TEST_CASE("validate_mdns_options rejects a tc_wait_max above one hour", "[mdns_options][validate]")
{
    mdns_options opts;
    opts.tc_wait_max = opts.tc_wait_cap = std::chrono::hours{1} + std::chrono::milliseconds{1};
    CHECK(validate_mdns_options(opts) == std::errc::invalid_argument);

    opts.tc_wait_max = opts.tc_wait_cap = std::chrono::milliseconds::max();
    CHECK(validate_mdns_options(opts) == std::errc::invalid_argument);
}

TEST_CASE("validate_mdns_options accepts a tc_wait_max and tc_wait_cap of one hour and rejects a larger tc_wait_cap",
          "[mdns_options][validate]")
{
    mdns_options opts;
    opts.tc_wait_max = opts.tc_wait_cap = std::chrono::hours{1};
    CHECK_FALSE(validate_mdns_options(opts));

    opts = mdns_options{};
    opts.tc_wait_cap = std::chrono::milliseconds::max();
    CHECK(validate_mdns_options(opts) == mdns_error::invalid_argument);
}

TEST_CASE("validate_mdns_options rejects a NaN, infinite, zero or below-one backoff_multiplier",
          "[mdns_options][validate]")
{
    constexpr double inf = std::numeric_limits<double>::infinity();
    for(double multiplier : {std::numeric_limits<double>::quiet_NaN(), inf, -inf, -0.0, 0.999})
    {
        INFO("backoff_multiplier: " << multiplier);
        CHECK(validate_mdns_options(mdns_options{.backoff_multiplier = multiplier}) == mdns_error::invalid_argument);
    }
}

TEST_CASE("validate_mdns_options accepts a backoff_multiplier of one and of the largest finite double",
          "[mdns_options][validate]")
{
    CHECK_FALSE(validate_mdns_options(mdns_options{.backoff_multiplier = 1.0}));
    CHECK_FALSE(validate_mdns_options(mdns_options{.backoff_multiplier = std::numeric_limits<double>::max()}));
}

TEST_CASE("mdns_options has max_known_answers, unlimited by default", "[mdns_options]")
{
    STATIC_CHECK(has_max_known_answers<mdns_options>);
    CHECK(mdns_options{}.max_known_answers == 0);
}

TEST_CASE("mdns_options has no record_ttl", "[mdns_options]")
{
    STATIC_CHECK_FALSE(has_record_ttl<mdns_options>);
}

TEST_CASE("validate_mdns_options accepts every max_known_answers", "[mdns_options][validate]")
{
    for(std::size_t cap : {std::size_t{0}, std::size_t{1}, std::numeric_limits<std::size_t>::max()})
    {
        mdns_options opts;
        opts.max_known_answers = cap;
        CHECK_FALSE(validate_mdns_options(opts));
    }
}

TEST_CASE("mdns_options limits a query packet to 1452 bytes by default", "[mdns_options]")
{
    CHECK(mdns_options{}.max_query_payload == 1452);
}

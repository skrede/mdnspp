#include "mdnspp/mdns_error.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"

#include "mdnspp/detail/mdns_options_validation.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <limits>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <type_traits>
#include <system_error>
#include <initializer_list>

using namespace mdnspp;
using mdnspp::testing::mock_policy;
using mdnspp::testing::mock_executor;
using mdnspp::detail::validate_mdns_options;
using namespace std::chrono_literals;

namespace {

constexpr double quiet_nan = std::numeric_limits<double>::quiet_NaN();
constexpr double infinity = std::numeric_limits<double>::infinity();
constexpr std::chrono::milliseconds limit = std::chrono::hours{1};
constexpr std::chrono::milliseconds over_limit = limit + 1ms;

template <typename T>
struct row
{
    T value;
    bool valid;
};

void check_verdict(const mdns_options &opts, bool valid)
{
    const std::error_code ec = validate_mdns_options(opts);
    if(valid)
        CHECK_FALSE(ec);
    else
        CHECK(ec == mdns_error::invalid_argument);
}

template <typename T>
void check_field(T mdns_options::*field, std::initializer_list<row<std::type_identity_t<T>>> rows,
                 mdns_options base = {})
{
    for(const auto &r : rows)
    {
        CAPTURE(r.value);
        mdns_options opts = base;
        opts.*field = r.value;
        check_verdict(opts, r.valid);
    }
}

std::error_code querier_error_code(const mdns_options &opts)
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    std::error_code ec;
    basic_querier<mock_policy> peer{ex, query_options{}, {}, opts, ec};
    return ec;
}

std::error_code querier_thrown(const mdns_options &opts)
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    try
    {
        basic_querier<mock_policy> peer{ex, query_options{}, {}, opts};
    }
    catch(const std::system_error &e)
    {
        return e.code();
    }
    return {};
}

}

TEST_CASE("a querier with a 16-byte query payload fails with the library code in both forms",
          "[validation_mdns_options_limits]")
{
    const mdns_options opts{.max_query_payload = 16};
    CHECK(querier_error_code(opts) == mdns_error::invalid_argument);
    CHECK(querier_thrown(opts) == mdns_error::invalid_argument);
}

TEST_CASE("max_query_payload holds a header and the smallest question and fits the UDP payload limit",
          "[validation_mdns_options_limits]")
{
    check_field(&mdns_options::max_query_payload, {{16, false}, {17, true}, {9000, true}, {9001, false}});
}

TEST_CASE("receive_ttl_minimum fits one octet and max_known_answers is unbounded", "[validation_mdns_options_limits]")
{
    check_field(&mdns_options::receive_ttl_minimum, {{0, true}, {255, true}, {256, false}});
    check_field(&mdns_options::max_known_answers, {{std::numeric_limits<std::size_t>::max(), true}});
    check_verdict(mdns_options{}, true);
}

TEST_CASE("the suppression fractions lie strictly between zero and one", "[validation_mdns_options_limits]")
{
    for(double mdns_options::*field : {&mdns_options::ka_suppression_fraction, &mdns_options::tc_suppression_fraction})
        check_field(field,
                    {{quiet_nan, false}, {0.0, false}, {-0.0, false}, {1.0, false}, {infinity, false}, {0.5, true}});
}

TEST_CASE("refresh_jitter_pct lies in [0, 1) and keeps the last refresh threshold below one",
          "[validation_mdns_options_limits]")
{
    constexpr auto jitter = &mdns_options::refresh_jitter_pct;
    const mdns_options defaults{.ttl_refresh_thresholds = {0.80, 0.85, 0.90, 0.95}};
    check_field(jitter, {{quiet_nan, false}, {-0.01, false}, {1.0, false}, {infinity, false}}, defaults);
    check_field(jitter, {{0.0, true}, {-0.0, true}, {0.05, false}, {0.04, true}}, defaults);
    const mdns_options no_thresholds{.ttl_refresh_thresholds = {}};
    check_field(jitter, {{0.0, true}, {0.99, true}, {1.0, false}, {quiet_nan, false}}, no_thresholds);
}

TEST_CASE("ttl_refresh_thresholds ascend strictly inside (0, 1) and may be empty", "[validation_mdns_options_limits]")
{
    using list = std::vector<double>;
    constexpr auto field = &mdns_options::ttl_refresh_thresholds;
    const mdns_options no_jitter{.refresh_jitter_pct = 0.0};
    check_field(field, {{list{0.8, 0.8}, false}, {list{0.9, 0.8}, false}, {list{0.8, 0.9}, true}}, no_jitter);
    check_field(field, {{list{quiet_nan}, false}, {list{0.8, quiet_nan}, false}, {list{quiet_nan, 0.8}, false}},
                no_jitter);
    check_field(field, {{list{0.0}, false}, {list{1.0}, false}, {list{infinity}, false}, {list{}, true}}, no_jitter);
}

TEST_CASE("intervals, delays and waits are accepted at the one-hour limit and rejected above it",
          "[validation_mdns_options_limits]")
{
    check_field(&mdns_options::initial_interval, {{limit, true}, {over_limit, false}});
    check_field(&mdns_options::max_interval, {{limit, true}, {over_limit, false}});
    check_field(&mdns_options::response_delay_max, {{limit, true}, {over_limit, false}});
    check_field(&mdns_options::qu_response_window, {{limit, true}, {over_limit, false}});
    check_field(&mdns_options::tc_wait_cap, {{limit, true}, {over_limit, false}});
    check_field(&mdns_options::tc_wait_max, {{limit, true}, {over_limit, false}}, mdns_options{.tc_wait_cap = limit});
}

TEST_CASE("tc_continuation_delay lies between zero and the one-hour limit", "[validation_mdns_options_limits]")
{
    check_field(&mdns_options::tc_continuation_delay,
                {{-1us, false}, {0us, true}, {limit, true}, {limit + 1us, false}});
}

TEST_CASE("equal ends of every ordered duration pair are accepted", "[validation_mdns_options_limits]")
{
    const mdns_options defaults;
    check_field(&mdns_options::response_delay_min, {{defaults.response_delay_max, true}});
    check_field(&mdns_options::tc_wait_min, {{defaults.tc_wait_max, true}});
    check_field(&mdns_options::tc_wait_cap, {{defaults.tc_wait_max, true}});
    check_field(&mdns_options::initial_interval, {{defaults.max_interval, true}});
}

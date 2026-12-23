#include "mdnspp/mdns_options.h"
#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"
#include "mdnspp/socket_options.h"
#include "mdnspp/basic_service_discovery.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/generators/catch_generators.hpp>
#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_template_test_macros.hpp>

#include <chrono>
#include <utility>
#include <system_error>

namespace {

using std::chrono::milliseconds;
using discovery = mdnspp::basic_service_discovery<mdnspp::testing::mock_policy>;
using querier = mdnspp::basic_querier<mdnspp::testing::mock_policy>;

constexpr milliseconds one_year = std::chrono::duration_cast<milliseconds>(std::chrono::hours(24 * 365));

mdnspp::query_options with_max_duration(milliseconds value)
{
    return mdnspp::query_options{.max_duration = value};
}

mdnspp::query_options with_silence_timeout(milliseconds value)
{
    return mdnspp::query_options{.silence_timeout = value};
}

template <typename Peer>
std::error_code error_code_form(mdnspp::query_options opts)
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mdnspp::testing::mock_executor ex;
    std::error_code ec;
    Peer peer{ex, std::move(opts), mdnspp::socket_options{}, mdnspp::mdns_options{}, ec};
    return ec;
}

template <typename Peer>
std::error_code throwing_form(mdnspp::query_options opts)
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mdnspp::testing::mock_executor ex;
    try
    {
        Peer peer{ex, std::move(opts)};
    }
    catch(const std::system_error &e)
    {
        return e.code();
    }
    return {};
}

}

TEMPLATE_TEST_CASE("a max_duration above 365 days is rejected by both constructor forms", "[resolver_query_deadline]",
                   discovery, querier)
{
    const milliseconds value = GENERATE(milliseconds::max(), one_year + milliseconds{1});

    CHECK(error_code_form<TestType>(with_max_duration(value)) == std::errc::invalid_argument);
    CHECK(throwing_form<TestType>(with_max_duration(value)) == std::errc::invalid_argument);
}

TEMPLATE_TEST_CASE("a silence_timeout above 365 days is rejected by both constructor forms",
                   "[resolver_query_deadline]", discovery, querier)
{
    const milliseconds value = GENERATE(milliseconds::max(), one_year + milliseconds{1});

    CHECK(error_code_form<TestType>(with_silence_timeout(value)) == std::errc::invalid_argument);
    CHECK(throwing_form<TestType>(with_silence_timeout(value)) == std::errc::invalid_argument);
}

TEMPLATE_TEST_CASE("a max_duration or silence_timeout of 365 days is accepted", "[resolver_query_deadline]",
                   discovery, querier)
{
    CHECK_FALSE(error_code_form<TestType>(with_max_duration(one_year)));
    CHECK_FALSE(throwing_form<TestType>(with_max_duration(one_year)));
    CHECK_FALSE(error_code_form<TestType>(with_silence_timeout(one_year)));
    CHECK_FALSE(throwing_form<TestType>(with_silence_timeout(one_year)));
}

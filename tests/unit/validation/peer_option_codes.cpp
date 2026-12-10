#include "mdnspp/ip_address.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/service_info.h"
#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"
#include "mdnspp/basic_observer.h"
#include "mdnspp/basic_service_server.h"
#include "mdnspp/basic_service_monitor.h"
#include "mdnspp/basic_service_discovery.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>
#include <catch2/catch_template_test_macros.hpp>

#include <chrono>
#include <limits>
#include <utility>
#include <system_error>

using namespace mdnspp;
using mdnspp::testing::mock_policy;
using mdnspp::testing::mock_executor;

namespace {

struct querier_family
{
    template <typename... Ec>
    static void construct(mock_executor &ex, mdns_options m, Ec &...ec)
    {
        basic_querier<mock_policy> peer{ex, query_options{}, {}, std::move(m), ec...};
    }
};

struct zero_silence_querier_family
{
    template <typename... Ec>
    static void construct(mock_executor &ex, mdns_options m, Ec &...ec)
    {
        query_options q{.silence_timeout = std::chrono::milliseconds{0}};
        basic_querier<mock_policy> peer{ex, std::move(q), {}, std::move(m), ec...};
    }
};

struct discovery_family
{
    template <typename... Ec>
    static void construct(mock_executor &ex, mdns_options m, Ec &...ec)
    {
        basic_service_discovery<mock_policy> peer{ex, query_options{}, {}, std::move(m), ec...};
    }
};

struct observer_family
{
    template <typename... Ec>
    static void construct(mock_executor &ex, mdns_options m, Ec &...ec)
    {
        basic_observer<mock_policy> peer{ex, observer_options{}, {}, std::move(m), ec...};
    }
};

struct monitor_family
{
    template <typename... Ec>
    static void construct(mock_executor &ex, mdns_options m, Ec &...ec)
    {
        basic_service_monitor<mock_policy> peer{ex, monitor_options{}, {}, std::move(m), cache_options{}, ec...};
    }
};

struct server_family
{
    template <typename... Ec>
    static void construct(mock_executor &ex, mdns_options m, Ec &...ec)
    {
        service_info info;
        info.service_name = "MyService._http._tcp.local.";
        info.service_type = "_http._tcp.local.";
        info.hostname = "myhost.local.";
        info.port = 8080;
        info.addresses = {make_ip_address("192.0.2.10")};
        basic_service_server<mock_policy> peer{ex, std::move(info), service_options{}, {}, std::move(m), ec...};
    }
};

template <typename Family>
std::error_code error_code_form(mdns_options opts)
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    std::error_code ec;
    Family::construct(ex, std::move(opts), ec);
    return ec;
}

template <typename Family>
std::error_code throwing_form(mdns_options opts)
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    try
    {
        Family::construct(ex, std::move(opts));
    }
    catch(const std::system_error &e)
    {
        return e.code();
    }
    return {};
}

template <typename Family>
void check_both_forms(const mdns_options &opts)
{
    const std::error_code from_ec = error_code_form<Family>(opts);
    const std::error_code thrown = throwing_form<Family>(opts);

    CHECK(from_ec == mdns_error::invalid_argument);
    CHECK(thrown == mdns_error::invalid_argument);
    CHECK(from_ec == std::errc::invalid_argument);
    CHECK(thrown == std::errc::invalid_argument);
}

}

TEMPLATE_TEST_CASE("a NaN backoff_multiplier fails construction with the library code in both forms",
                   "[validation_peer_option_codes]", querier_family, discovery_family, observer_family,
                   monitor_family, server_family)
{
    check_both_forms<TestType>(mdns_options{.backoff_multiplier = std::numeric_limits<double>::quiet_NaN()});
}

TEST_CASE("a zero silence_timeout fails querier construction with the library code in both forms",
          "[validation_peer_option_codes]")
{
    check_both_forms<zero_silence_querier_family>(mdns_options{});
}

#include "mdnspp/ip_address.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"
#include "mdnspp/basic_service_server.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <limits>
#include <utility>
#include <type_traits>
#include <system_error>
#include <initializer_list>

using namespace mdnspp;
using mdnspp::testing::mock_policy;
using mdnspp::testing::mock_executor;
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

service_info valid_info()
{
    service_info info;
    info.service_name = "Limits._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "limits.local.";
    info.port = 8080;
    info.addresses = {make_ip_address("192.0.2.30")};
    return info;
}

std::error_code construction_error(service_options opts, mdns_options mdns_opts = {})
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    std::error_code ec;
    basic_service_server<mock_policy> server{ex, valid_info(), std::move(opts), {}, std::move(mdns_opts), ec};
    return ec;
}

void check_verdict(std::error_code ec, bool valid)
{
    if(valid)
        CHECK_FALSE(ec);
    else
        CHECK(ec == mdns_error::invalid_argument);
}

template <typename T>
void check_field(T service_options::*field, std::initializer_list<row<std::type_identity_t<T>>> rows)
{
    for(const auto &r : rows)
    {
        CAPTURE(r.value);
        service_options opts;
        opts.*field = r.value;
        check_verdict(construction_error(std::move(opts)), r.valid);
    }
}

}

TEST_CASE("the default service options are accepted", "[validation_service_options_limits]")
{
    CHECK_FALSE(construction_error(service_options{}));
}

TEST_CASE("probe_interval lies in (0, one hour]", "[validation_service_options_limits]")
{
    check_field(&service_options::probe_interval,
                {{0ms, false}, {-1ms, false}, {1ms, true}, {limit, true}, {over_limit, false}});
}

TEST_CASE("probe_defer_delay and probe_initial_delay_max lie in [0, one hour]", "[validation_service_options_limits]")
{
    for(auto field : {&service_options::probe_defer_delay, &service_options::probe_initial_delay_max})
        check_field(field, {{-1ms, false}, {0ms, true}, {limit, true}, {over_limit, false}});
}

TEST_CASE("announce_interval lies in [one second, one hour]", "[validation_service_options_limits]")
{
    check_field(&service_options::announce_interval,
                {{999ms, false}, {1000ms, true}, {limit, true}, {over_limit, false}});
}

TEST_CASE("announce_growth_factor lies in [1, 4] and refuses NaN and infinity", "[validation_service_options_limits]")
{
    check_field(&service_options::announce_growth_factor,
                {{quiet_nan, false}, {infinity, false}, {0.999, false}, {4.001, false}, {1.0, true}, {4.0, true}});
}

TEST_CASE("legacy_unicast_ttl lies in (0, one hour]", "[validation_service_options_limits]")
{
    for(const row<std::chrono::seconds> r : {row<std::chrono::seconds>{0s, false}, {1s, true}, {3600s, true},
                                             {3601s, false}})
    {
        CAPTURE(r.value);
        check_verdict(construction_error(service_options{}, mdns_options{.legacy_unicast_ttl = r.value}), r.valid);
    }
}

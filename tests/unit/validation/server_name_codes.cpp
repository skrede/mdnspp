#include "mdnspp/ip_address.h"
#include "mdnspp/mdns_error.h"
#include "mdnspp/mdns_options.h"
#include "mdnspp/service_info.h"
#include "mdnspp/service_options.h"
#include "mdnspp/basic_service_server.h"

#include "mdnspp/detail/server_validate.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"
#include "mdnspp/testing/mock_executor.h"

#include <catch2/catch_test_macros.hpp>

#include <span>
#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <functional>
#include <string_view>
#include <system_error>

using namespace mdnspp;
using mdnspp::testing::mock_policy;
using mdnspp::testing::mock_executor;
using namespace std::chrono_literals;

namespace {

service_info valid_info()
{
    service_info info;
    info.service_name = "MyService._http._tcp.local.";
    info.service_type = "_http._tcp.local.";
    info.hostname = "myhost.local.";
    info.port = 8080;
    info.addresses = {make_ip_address("192.0.2.10")};
    return info;
}

struct construction
{
    service_info info;
    service_options opts;
    mdns_options mdns_opts;
};

using edit = std::function<void(construction &)>;

construction edited(const edit &change)
{
    construction c{valid_info(), {}, {}};
    change(c);
    return c;
}

std::error_code reported_error(const edit &change)
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    std::error_code ec;
    construction c = edited(change);
    basic_service_server<mock_policy> server{ex, std::move(c.info), std::move(c.opts), {}, std::move(c.mdns_opts), ec};
    return ec;
}

std::error_code thrown_error(const edit &change)
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    construction c = edited(change);
    try
    {
        basic_service_server<mock_policy> server{ex, std::move(c.info), std::move(c.opts), {}, std::move(c.mdns_opts)};
    }
    catch(const std::system_error &e)
    {
        return e.code();
    }
    return {};
}

void check_both_forms(const edit &change, mdns_error expected)
{
    CHECK(reported_error(change) == expected);
    CHECK(thrown_error(change) == expected);
}

void check_name(const edit &change)
{
    check_both_forms(change, mdns_error::invalid_name);
}

void check_option(const edit &change)
{
    check_both_forms(change, mdns_error::invalid_argument);
}

}

TEST_CASE("an empty or root server name fails construction with invalid_name in both forms",
          "[validation_server_name_codes]")
{
    SECTION("empty instance") { check_name([](construction &c) { c.info.service_name = ""; }); }
    SECTION("empty service type") { check_name([](construction &c) { c.info.service_type = ""; }); }
    SECTION("empty hostname") { check_name([](construction &c) { c.info.hostname = ""; }); }
    SECTION("root hostname") { check_name([](construction &c) { c.info.hostname = "."; }); }
    SECTION("a 64-octet instance label")
    {
        check_name([](construction &c) { c.info.service_name = std::string(64, 'a') + "._http._tcp.local."; });
    }
    SECTION("an invalid option as well")
    {
        check_name([](construction &c)
        {
            c.info.hostname = "";
            c.opts.announce_count = 9;
        });
    }
}

TEST_CASE("an invalid server option fails construction with invalid_argument in both forms",
          "[validation_server_name_codes]")
{
    SECTION("nine announcements") { check_option([](construction &c) { c.opts.announce_count = 9; }); }
    SECTION("a probe ceiling over the IPv4 group's")
    {
        check_option([](construction &c) { c.opts.max_probe_payload = 8973; });
    }
    SECTION("a zero record TTL") { check_option([](construction &c) { c.opts.ptr_ttl = 0s; }); }
    SECTION("a zero legacy unicast TTL") { check_option([](construction &c) { c.mdns_opts.legacy_unicast_ttl = 0s; }); }
}

TEST_CASE("a probe over a valid ceiling keeps probe_too_large", "[validation_server_name_codes]")
{
    check_both_forms([](construction &c) { c.opts.max_probe_payload = 50; }, mdns_error::probe_too_large);
}

TEST_CASE("a probe whose names cannot be encoded is refused with invalid_name", "[validation_server_name_codes]")
{
    const service_info info = valid_info();
    const std::vector<std::byte> probe = detail::build_probe_query(info);

    CHECK(detail::probe_error(std::span<const std::byte>{}, info, 8952) == mdns_error::invalid_name);
    CHECK_FALSE(detail::probe_error(probe, info, 8952));
}

TEST_CASE("an update with an empty instance is reported as invalid_name", "[validation_server_name_codes]")
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    std::vector<std::pair<std::error_code, std::string>> errors;
    service_options opts;
    opts.on_error = [&errors](std::error_code ec, std::string_view context) { errors.emplace_back(ec, context); };
    basic_service_server<mock_policy> server{ex, valid_info(), std::move(opts)};
    service_info bad = valid_info();
    bad.service_name = "";

    server.update_service_info(std::move(bad));
    ex.drain_posted();

    REQUIRE(errors.size() == 1);
    CHECK(errors.front().first == mdns_error::invalid_name);
    CHECK(errors.front().second == "update_service_info");
}

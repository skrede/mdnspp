#include "discovery/fixture.h"

#include "monitor/fixture.h"

#include "mdnspp/mdns_error.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <cstddef>
#include <system_error>

namespace {

constexpr const char *http = "_http._tcp.local";
constexpr const char *alpha = "Alpha._http._tcp.local";

template <typename Call>
void require_invalid_name(Call call)
{
    try
    {
        call();
        FAIL("expected std::system_error");
    }
    catch(const std::system_error &e)
    {
        REQUIRE(e.code() == mdnspp::mdns_error::invalid_name);
    }
}

std::size_t sent_count(monitor_fixture &f)
{
    f.ex.drain_posted();
    return f.socket().sent_packets().size();
}

void check_invalid_discovery(const discover_outcome &out)
{
    REQUIRE(out.fired);
    CHECK(out.ec == mdnspp::mdns_error::invalid_name);
}

}

TEST_CASE("an explicit query with an invalid name reports invalid_name and sends nothing", "[resolver_validation_queries]")
{
    monitor_fixture f{{}, no_refresh_options()};
    f.start();
    const std::size_t before = sent_count(f);
    std::error_code ec;

    f.mon.query_service_type("", ec);
    CHECK(ec == mdnspp::mdns_error::invalid_name);
    f.mon.query_service_type(".", ec);
    CHECK(ec == mdnspp::mdns_error::invalid_name);
    require_invalid_name([&] { f.mon.query_service_type("a..b"); });

    CHECK(sent_count(f) == before);
}

TEST_CASE("an instance query needs a name with a type part", "[resolver_validation_queries]")
{
    monitor_fixture f{{}, no_refresh_options()};
    f.start();
    const std::size_t before = sent_count(f);
    std::error_code ec;

    f.mon.query_service_instance("Svc", ec);
    CHECK(ec == mdnspp::mdns_error::invalid_name);
    f.mon.query_service_instance("", ec);
    CHECK(ec == mdnspp::mdns_error::invalid_name);
    require_invalid_name([&] { f.mon.query_service_instance("Svc"); });

    CHECK(sent_count(f) == before);
}

TEST_CASE("valid explicit queries clear the error code and send", "[resolver_validation_queries]")
{
    monitor_fixture f{{}, no_refresh_options()};
    f.start();
    std::error_code ec = std::make_error_code(std::errc::io_error);

    const std::size_t before_type = sent_count(f);
    f.mon.query_service_type(http, ec);
    CHECK_FALSE(ec);
    CHECK(sent_count(f) > before_type);

    ec = std::make_error_code(std::errc::io_error);
    const std::size_t before_instance = sent_count(f);
    f.mon.query_service_instance(alpha, ec);
    CHECK_FALSE(ec);
    CHECK(sent_count(f) > before_instance);
}

TEST_CASE("browse and discover reject the empty and root names with invalid_name", "[resolver_validation_queries]")
{
    discovery_fixture f;
    discovery_fixture g;

    f.sd.async_browse("", record_into(f.browsed));
    g.discover(record_into(g.found), ".");
    f.ex.drain_posted();
    g.ex.drain_posted();

    REQUIRE(f.browsed.fired);
    CHECK(f.browsed.ec == mdnspp::mdns_error::invalid_name);
    check_invalid_discovery(g.found);
    CHECK(f.sd.socket().sent_packets().empty());
    CHECK(g.sd.socket().sent_packets().empty());
}

TEST_CASE("a subtype discovery under the empty or root name is rejected", "[resolver_validation_queries]")
{
    discovery_fixture f;
    discovery_fixture g;

    f.sd.async_discover_subtype("", "printer", record_into(f.found));
    g.sd.async_discover_subtype(".", "printer", record_into(g.found));
    f.ex.drain_posted();
    g.ex.drain_posted();

    check_invalid_discovery(f.found);
    check_invalid_discovery(g.found);
}

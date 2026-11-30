#include "monitor/fixture.h"

#include "support/response_packets.h"

#include "mdnspp/mdns_error.h"

#include "mdnspp/detail/name_validation.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <system_error>

namespace {

using namespace mdnspp::test_support;

constexpr const char *http = "_http._tcp.local";
constexpr const char *alpha = "Alpha._http._tcp.local";
constexpr const char *any_case = "_HTTP._Tcp.LOCAL";

std::vector<std::string> rejected_names()
{
    return {"", ".", "a..b", ".a", "a\\", "a\\999", std::string(64, 'a') + "._tcp.local"};
}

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

void inject_alpha(monitor_fixture &f)
{
    f.inject(response_packet({ptr_record(http, alpha, 4500), srv_record(alpha, "alpha.local", 8080, 4500),
                              a_record("alpha.local", "192.0.2.10", 4500)}));
}

}

TEST_CASE("watch with an invalid name throws invalid_name and posts nothing", "[resolver_validation]")
{
    monitor_fixture f;

    for(const auto &name : rejected_names())
        require_invalid_name([&] { f.mon.watch(name); });

    CHECK(f.ex.m_posted.empty());
}

TEST_CASE("the error-code watch reports invalid_name for the empty, root and malformed names and posts nothing",
          "[resolver_validation]")
{
    monitor_fixture f;

    for(const auto &name : rejected_names())
    {
        std::error_code ec;
        f.mon.watch(name, ec);
        CHECK(ec == mdnspp::mdns_error::invalid_name);
    }

    CHECK(f.ex.m_posted.empty());
}

TEST_CASE("a valid name clears the error code and is watched", "[resolver_validation]")
{
    bool found = false;
    monitor_fixture f{flag_found(found), no_refresh_options()};
    std::error_code ec = std::make_error_code(std::errc::io_error);

    f.mon.watch(http, ec);
    f.ex.drain_posted();
    f.start();
    inject_alpha(f);

    CHECK_FALSE(ec);
    CHECK(found);
}

TEST_CASE("unwatch rejects the same names in both forms and posts nothing", "[resolver_validation]")
{
    monitor_fixture f;

    for(const auto &name : rejected_names())
    {
        std::error_code ec;
        f.mon.unwatch(name, ec);
        CHECK(ec == mdnspp::mdns_error::invalid_name);
        require_invalid_name([&] { f.mon.unwatch(name); });
    }

    CHECK(f.ex.m_posted.empty());
}

TEST_CASE("a label longer than 63 octets is rejected and 63 octets are accepted", "[resolver_validation]")
{
    monitor_fixture f;
    std::error_code ec;

    f.mon.watch(std::string(63, 'a') + "._tcp.local", ec);
    CHECK_FALSE(ec);
    f.mon.watch(std::string(64, 'a') + "._tcp.local", ec);
    CHECK(ec == mdnspp::mdns_error::invalid_name);
    f.mon.watch("_http", ec);
    CHECK_FALSE(ec);
}

TEST_CASE("an escaped dot and UTF-8 bytes are accepted", "[resolver_validation]")
{
    monitor_fixture f;
    std::error_code ec;

    f.mon.watch("a\\.b._tcp.local", ec);
    CHECK_FALSE(ec);
    f.mon.watch("caf\xC3\xA9._tcp.local", ec);
    CHECK_FALSE(ec);
    CHECK(f.ex.m_posted.size() == 2);
    CHECK_FALSE(mdnspp::detail::validate_dns_name("a\\.b", 1));
    CHECK(mdnspp::detail::validate_dns_name("a\\.b", 2) == mdnspp::mdns_error::invalid_name);
}

TEST_CASE("unwatch of an ASCII case variant removes the watch", "[resolver_validation]")
{
    bool found = false;
    monitor_fixture f{flag_found(found), no_refresh_options()};
    f.watch_and_start({http});

    f.mon.unwatch(any_case);
    f.ex.drain_posted();
    inject_alpha(f);

    CHECK_FALSE(found);
}

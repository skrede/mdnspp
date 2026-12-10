#include "mdnspp/mdns_error.h"
#include "mdnspp/service_type.h"

#include <catch2/catch_test_macros.hpp>

#include <string_view>
#include <system_error>

using mdnspp::mdns_error;
using mdnspp::make_service_type;
using mdnspp::service_type_info;

namespace {

void require_fields(std::string_view name, std::string_view full, std::string_view type_name,
                    std::string_view protocol, std::string_view domain)
{
    INFO("name: \"" << name << "\"");
    std::error_code ec;
    const service_type_info info = make_service_type(name, ec);
    REQUIRE_FALSE(ec);
    REQUIRE(info.service_type == full);
    REQUIRE(info.type_name == type_name);
    REQUIRE(info.protocol == protocol);
    REQUIRE(info.domain == domain);
}

void require_rejected(std::string_view name)
{
    INFO("name: \"" << name << "\"");
    std::error_code ec;
    make_service_type(name, ec);
    REQUIRE(ec == mdns_error::invalid_name);
}

}

TEST_CASE("make_service_type splits a complete service type", "[service_type]")
{
    require_fields("_http._tcp.local", "_http._tcp.local", "_http", "_tcp", "local");
    require_fields("_ipp._tcp.local.", "_ipp._tcp.local", "_ipp", "_tcp", "local");
    require_fields("_http._tcp.example.com", "_http._tcp.example.com", "_http", "_tcp", "example.com");
}

TEST_CASE("make_service_type rejects an incomplete service type", "[service_type]")
{
    require_rejected("_http");
    require_rejected("_http._tcp");
    require_rejected("._tcp.local");
    require_rejected("");
    require_rejected(".");
}

TEST_CASE("make_service_type throws system_error carrying invalid_name", "[service_type]")
{
    CHECK(make_service_type("_http._tcp.local").type_name == "_http");
    CHECK_THROWS_AS(make_service_type("http.tcp.local"), std::system_error);
    try
    {
        make_service_type("");
        FAIL("expected a throw");
    }
    catch(const std::system_error &e)
    {
        CHECK(e.code() == mdns_error::invalid_name);
    }
}

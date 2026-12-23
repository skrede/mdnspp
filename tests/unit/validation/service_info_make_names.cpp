#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"

#include <catch2/catch_test_macros.hpp>

#include <string_view>

using namespace mdnspp;

namespace {

expected<service_info, mdns_error> make_with_type(std::string_view type)
{
    return service_info::make("MyApp", type, 80, {.hostname = "myhost"});
}

}

TEST_CASE("make rejects a service type without underscore labels", "[validation_service_info_make]")
{
    auto info = make_with_type("http.tcp.local");

    REQUIRE_FALSE(info.has_value());
    CHECK(info.error() == mdns_error::invalid_name);
}

TEST_CASE("make rejects malformed service types", "[validation_service_info_make]")
{
    for(std::string_view type : {"_http..local", "_http._tcp.local\\", "_ht tp._tcp.local", "_http._icmp.local",
                                 "_abcdefghijklmnop._tcp.local", "_-http._tcp.local", "_http-._tcp.local",
                                 "_ht--tp._tcp.local", "_1234._tcp.local", "_._tcp", "", "."})
    {
        INFO("type: \"" << type << "\"");
        auto info = make_with_type(type);
        REQUIRE_FALSE(info.has_value());
        CHECK(info.error() == mdns_error::invalid_name);
    }
}

TEST_CASE("make rejects the subtype form", "[validation_service_info_make]")
{
    for(std::string_view type : {"printer._sub._http._tcp.local", "_printer._SUB._http._tcp", "printer._sub._http._tcp."})
    {
        INFO("type: \"" << type << "\"");
        auto info = make_with_type(type);
        REQUIRE_FALSE(info.has_value());
        CHECK(info.error() == mdns_error::invalid_name);
    }
}

TEST_CASE("make accepts well-formed service types and keeps the domain", "[validation_service_info_make]")
{
    for(std::string_view type : {"_x._udp", "_abcdefghijklmno._tcp", "_HTTP._TCP.local", "_companion-link._tcp.local"})
    {
        INFO("type: \"" << type << "\"");
        CHECK(make_with_type(type).has_value());
    }
    CHECK(make_with_type("_http._tcp")->service_type == "_http._tcp.local.");
    CHECK(make_with_type("_http._tcp.example.com.")->service_type == "_http._tcp.example.com.");
}

TEST_CASE("make tells an escaped trailing dot from the root dot", "[validation_service_info_make]")
{
    CHECK(make_with_type("_http._tcp.local\\.")->service_type == "_http._tcp.local\\..");
    CHECK(make_with_type("_http._tcp.local\\\\.")->service_type == "_http._tcp.local\\\\.");
    CHECK(make_with_type("_http._tcp.a\\\\")->service_type == "_http._tcp.a\\\\.");
}

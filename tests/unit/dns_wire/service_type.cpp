#include "helpers.h"

#include "mdnspp/service_type.h"

#include <system_error>

using mdnspp::make_service_type;

static void check_rejected(std::string_view given, std::string_view name)
{
    GIVEN(given)
    {
        std::error_code ec;
        make_service_type(name, ec);

        THEN("parsing fails with invalid_name")
        {
            REQUIRE(ec == mdnspp::mdns_error::invalid_name);
        }
    }
}

static void check_components(const mdnspp::service_type_info &info, std::string_view type_name,
                             std::string_view service_type)
{
    REQUIRE(info.type_name == type_name);
    REQUIRE(info.protocol == "_tcp");
    REQUIRE(info.domain == "local");
    REQUIRE(info.service_type == service_type);
}

SCENARIO("make_service_type splits PTR name into components", "[dns_wire][make_service_type]")
{
    GIVEN("the service type _http._tcp.local")
    {
        auto info = make_service_type("_http._tcp.local");
        THEN("type_name is _http, protocol is _tcp, domain is local")
        {
            check_components(info, "_http", "_http._tcp.local");
        }
    }

    GIVEN("the service type _ipp._tcp.local. with trailing dot")
    {
        auto info = make_service_type("_ipp._tcp.local.");
        THEN("trailing dot is stripped and components are correct")
        {
            check_components(info, "_ipp", "_ipp._tcp.local");
        }
    }
}

SCENARIO("make_service_type rejects structurally incomplete names", "[dns_wire][make_service_type]")
{
    check_rejected("a name missing the domain label", "_http._tcp");
    check_rejected("a single label", "_http");
    check_rejected("an empty label between dots", "_http..local");
    check_rejected("an empty string", "");
}

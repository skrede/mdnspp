#include "discovery/fixture.h"

#include "mdnspp/mdns_error.h"
#include "mdnspp/service_type.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <string_view>
#include <system_error>

using namespace mdnspp;

namespace {

struct accepted_case
{
    std::string_view text;
    std::string_view service_type;
    std::string_view type_name;
    std::string_view protocol;
    std::string_view domain;
};

service_type_info parse_ok(std::string_view text)
{
    std::error_code ec;
    service_type_info info = make_service_type(text, ec);
    INFO("text: \"" << text << "\"");
    REQUIRE_FALSE(ec);
    return info;
}

void require_rejected(std::string_view text)
{
    std::error_code ec;
    INFO("text: \"" << text << "\"");
    make_service_type(text, ec);
    CHECK(ec == mdns_error::invalid_name);
}

}

TEST_CASE("a service type without underscore labels is rejected", "[validation_service_type_grammar]")
{
    require_rejected("http.tcp.local");
}

TEST_CASE("malformed service types are rejected", "[validation_service_type_grammar]")
{
    for(std::string_view text : {"_http..local", "_http._tcp.local\\", "_ht tp._tcp.local", "_http._icmp.local",
                                 "_abcdefghijklmnop._tcp.local", "_-http._tcp.local", "_http-._tcp.local",
                                 "_ht--tp._tcp.local", "_1234._tcp.local", "_._tcp.local", "_http._tcp.", "_http._tcp",
                                 "_http", "", ".", "._tcp.local", "_http._tcp..local", "_ab\\.c._tcp.local"})
        require_rejected(text);
}

TEST_CASE("service labels are counted in octets after unescaping", "[validation_service_type_grammar]")
{
    CHECK(parse_ok("_h\\116tp._tcp.local").type_name == "_http");
    require_rejected("_ht\xc3\xa9p._tcp.local");
    require_rejected("_ht\\233p._tcp.local");
    CHECK(parse_ok("_abcdefghijklmno._tcp.local").type_name == "_abcdefghijklmno");
}

TEST_CASE("well-formed service types are split into their labels", "[validation_service_type_grammar]")
{
    const std::vector<accepted_case> cases{
        {"_http._tcp.local", "_http._tcp.local", "_http", "_tcp", "local"},
        {"_x._udp.local", "_x._udp.local", "_x", "_udp", "local"},
        {"_HTTP._TCP.local", "_HTTP._TCP.local", "_HTTP", "_TCP", "local"},
        {"_ipp._tcp.local.", "_ipp._tcp.local", "_ipp", "_tcp", "local"},
        {"_http._tcp.example.com", "_http._tcp.example.com", "_http", "_tcp", "example.com"}};
    for(const accepted_case &c : cases)
    {
        const service_type_info info = parse_ok(c.text);
        CHECK(info.service_type == c.service_type);
        CHECK(info.type_name == c.type_name);
        CHECK(info.protocol == c.protocol);
        CHECK(info.domain == c.domain);
        CHECK(info.subtype.empty());
    }
}

TEST_CASE("common service types in use pass the grammar", "[validation_service_type_grammar]")
{
    for(std::string_view text : {"_airplay._tcp.local", "_googlecast._tcp.local", "_companion-link._tcp.local",
                                 "_raop._tcp.local", "_sleep-proxy._udp.local", "_sub._tcp.local"})
        CHECK(parse_ok(text).service_type == text);
}

TEST_CASE("a subtype is reported apart from the base service type", "[validation_service_type_grammar]")
{
    const service_type_info plain = parse_ok("printer._sub._http._tcp.local");
    CHECK(plain.subtype == "printer");
    CHECK(plain.service_type == "_http._tcp.local");
    CHECK(plain.type_name == "_http");
    CHECK(parse_ok("_printer._SUB._http._tcp.local").subtype == "_printer");
    CHECK(parse_ok("a\\.b._sub._http._tcp.local").subtype == "a\\.b");
}

TEST_CASE("a malformed subtype form is rejected", "[validation_service_type_grammar]")
{
    for(std::string_view text : {"printer._sub._http.local", "printer._sub._tcp.local", "._sub._http._tcp.local",
                                 "printer._sub._http._tcp", "printer._sub._ht tp._tcp.local"})
        require_rejected(text);
}

TEST_CASE("enumeration lists only well-formed service types", "[validation_service_type_grammar]")
{
    enumerate_outcome types;
    discovery_fixture f;
    f.enqueue(make_ptr_response("_services._dns-sd._udp.local.", "http.tcp.local."));
    f.enqueue(make_ptr_response("_services._dns-sd._udp.local.", "_airplay._tcp.local."));

    f.sd.async_enumerate_types(record_into(types));
    f.fire_delay();
    f.fire_silence();

    check_completed(types);
    REQUIRE(types.results.size() == 1);
    CHECK(types.results[0].service_type == "_airplay._tcp.local");
}

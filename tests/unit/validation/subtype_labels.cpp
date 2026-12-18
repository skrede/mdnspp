#include "discovery/fixture.h"

#include "mdnspp/mdns_error.h"
#include "mdnspp/service_info.h"

#include "mdnspp/detail/server_identity.h"
#include "mdnspp/detail/server_validate.h"

#include <catch2/catch_test_macros.hpp>

#include <string>
#include <vector>
#include <string_view>

using namespace mdnspp;

namespace {

expected<service_info, mdns_error> make_with_subtypes(std::vector<std::string> subtypes,
                                                      std::string_view type = "_http._tcp.local.")
{
    return service_info::make("MyApp", type, 80, {.hostname = "myhost", .subtypes = std::move(subtypes)});
}

std::string long_domain_type()
{
    return "_http._tcp." + std::string(60, 'a') + "." + std::string(60, 'b') + "." + std::string(60, 'c') + ".";
}

}

TEST_CASE("make rejects a subtype that is not exactly one label", "[validation_subtype_labels]")
{
    for(std::string_view sub : {"", ".", "a.b", "_printer.", "a\\"})
    {
        INFO("subtype: \"" << sub << "\"");
        auto info = make_with_subtypes({std::string(sub)});
        REQUIRE_FALSE(info.has_value());
        CHECK(info.error() == mdns_error::invalid_name);
    }
    CHECK_FALSE(make_with_subtypes({std::string(64, 'a')}).has_value());
}

TEST_CASE("make accepts one-label subtypes in presentation form", "[validation_subtype_labels]")
{
    for(std::string_view sub : {"_printer", "printer", "a\\.b", "_printer\\.", "\\226\\130\\172"})
    {
        INFO("subtype: \"" << sub << "\"");
        CHECK(make_with_subtypes({std::string(sub)}).has_value());
    }
    CHECK(make_with_subtypes({std::string(63, 'a')}).has_value());
}

TEST_CASE("make rejects subtypes that differ only in ASCII case", "[validation_subtype_labels]")
{
    auto info = make_with_subtypes({"_printer", "_scanner", "_PRINTER"});

    REQUIRE_FALSE(info.has_value());
    CHECK(info.error() == mdns_error::invalid_name);
    CHECK(make_with_subtypes({"_printer", "_scanner"}).has_value());
}

TEST_CASE("make rejects a subtype whose browse name would exceed 255 octets", "[validation_subtype_labels]")
{
    REQUIRE(make_with_subtypes({"_p"}, long_domain_type()).has_value());
    CHECK_FALSE(make_with_subtypes({std::string(63, 'p')}, long_domain_type()).has_value());
}

TEST_CASE("a server refuses a service_info carrying a malformed subtype", "[validation_subtype_labels]")
{
    auto info = make_with_subtypes({"_printer"});
    REQUIRE(info.has_value());
    CHECK_FALSE(detail::invalid_service_names(*info));

    info->subtypes = {"a.b"};
    CHECK(detail::invalid_service_names(*info));
    info->subtypes = {"_printer", "_Printer"};
    CHECK(detail::invalid_service_names(*info));
}

TEST_CASE("a subtype change in ASCII case only is not a rename", "[validation_subtype_labels]")
{
    auto current = make_with_subtypes({"_printer", "_scanner"});
    auto next = make_with_subtypes({"_SCANNER", "_Printer"});
    REQUIRE(current.has_value());
    REQUIRE(next.has_value());

    CHECK_FALSE(detail::identity_renamed(*current, *next));
    next->subtypes = {"_scanner", "_fax"};
    CHECK(detail::identity_renamed(*current, *next));
}

TEST_CASE("async_discover_subtype rejects a subtype that is not one label", "[validation_subtype_labels]")
{
    discovery_fixture f;

    f.sd.async_discover_subtype("_http._tcp.local.", "a.b", record_into(f.found));
    f.ex.drain_posted();

    REQUIRE(f.found.fired);
    CHECK(f.found.ec == mdns_error::invalid_name);
    CHECK(f.sd.socket().sent_packets().empty());
}

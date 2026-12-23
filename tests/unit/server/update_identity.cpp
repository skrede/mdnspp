#include "identity_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <utility>
#include <optional>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

const char *old_name = "MyService._http._tcp.local.";

service_options with_subtypes(bool announce)
{
    service_options opts;
    opts.announce_subtypes = announce;
    return opts;
}

service_info printer_info()
{
    service_info info = make_test_info();
    info.subtypes = {"_printer"};
    return info;
}

service_info dual_stack_info()
{
    service_info info = make_test_info();
    info.addresses.push_back(make_ip_address("fe80::1"));
    return info;
}

service_info external_host_info()
{
    service_info info = make_test_info();
    info.addresses.clear();
    info.host_ownership = mdnspp::host_ownership::external;
    return info;
}

}

TEST_CASE("a service type change withdraws the old type's PTR and probes the new name",
          "[service_server][update][goodbye]")
{
    service_info retyped = make_test_info();
    retyped.service_type = "_ipp._tcp.local.";
    retyped.service_name = "MyService._ipp._tcp.local.";
    server_fixture f;
    f.go_live();
    f.clear_sent();

    f.update(std::move(retyped));

    REQUIRE(f.sent().size() == 1);
    CHECK(has_rr_for(f.sent().front(), dns_type::ptr, "_http._tcp.local.", old_name));
    CHECK_FALSE(names_anything_with(f.sent().front(), "_ipp"));
    f.fire();
    CHECK(is_probe_for(f.sent().back(), "_ipp"));
}

TEST_CASE("a removed subtype's PTR is withdrawn with announce_subtypes on and the instance is probed",
          "[service_server][update][goodbye][subtype]")
{
    server_fixture f{printer_info(), with_subtypes(true)};
    f.go_live();
    f.clear_sent();

    f.update(make_test_info());

    REQUIRE(f.sent().size() == 1);
    CHECK(is_withdrawal(f.sent().front()));
    CHECK(has_rr_for(f.sent().front(), dns_type::ptr, "_printer._sub._http._tcp.local.", old_name));
    CHECK_FALSE(has_rr(f.sent().front(), dns_type::srv, old_name));
    CHECK_FALSE(names_anything_with(f.sent().front(), "_services"));
    f.fire();
    CHECK(is_probe_for(f.sent().back(), "MyService"));
}

TEST_CASE("a removed subtype withdraws nothing with announce_subtypes off and the instance is probed",
          "[service_server][update][goodbye][subtype]")
{
    server_fixture f{printer_info(), with_subtypes(false)};
    f.go_live();
    f.clear_sent();

    f.update(make_test_info());

    CHECK(f.sent().empty());
    f.fire();
    REQUIRE(f.sent().size() == 1);
    CHECK(is_probe_for(f.sent().back(), "MyService"));
}

TEST_CASE("an added subtype alone is probed", "[service_server][update][subtype]")
{
    server_fixture f;
    f.go_live();
    f.clear_sent();

    f.update(printer_info());

    CHECK(f.sent().empty());
    f.fire();
    REQUIRE(f.sent().size() == 1);
    CHECK(is_probe_for(f.sent().back(), "MyService"));
}

TEST_CASE("flipping an owned host to external withdraws its addresses without probing",
          "[service_server][update][goodbye][host-ownership]")
{
    server_fixture f{dual_stack_info()};
    f.go_live();
    f.clear_sent();
    service_info external = external_host_info();
    external.addresses.clear();

    f.update(std::move(external));

    REQUIRE(f.sent().size() >= 2);
    CHECK(is_withdrawal(f.sent().front()));
    CHECK(has_rr(f.sent().front(), dns_type::a, "myhost.local."));
    CHECK(has_rr(f.sent().front(), dns_type::aaaa, "myhost.local."));
    CHECK_FALSE(has_rr(f.sent().front(), dns_type::srv, old_name));
    CHECK_FALSE(any_probe(f.sent()));
    const std::vector<sent_packet> announced(f.sent().begin() + 1, f.sent().end());
    CHECK_FALSE(any_address_record(announced));
}

TEST_CASE("flipping an external host to owned probes", "[service_server][update][host-ownership]")
{
    server_fixture f{external_host_info()};
    f.go_live();
    f.clear_sent();

    f.update(make_test_info());

    CHECK(f.sent().empty());
    f.fire();
    REQUIRE(f.sent().size() == 1);
    CHECK(is_probe_for(f.sent().back(), "MyService"));
}

TEST_CASE("an owned server that drops its IPv6 address withdraws the AAAA only",
          "[service_server][update][goodbye][host-ownership]")
{
    server_fixture f{dual_stack_info()};
    f.go_live();
    f.clear_sent();

    f.update(make_test_info());

    REQUIRE(f.sent().size() >= 2);
    CHECK(is_withdrawal(f.sent().front()));
    CHECK(has_rr(f.sent().front(), dns_type::aaaa, "myhost.local."));
    CHECK_FALSE(has_rr(f.sent().front(), dns_type::a, "myhost.local."));
    CHECK_FALSE(any_probe(f.sent()));
}

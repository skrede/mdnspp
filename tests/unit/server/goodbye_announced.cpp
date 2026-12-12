#include "identity_helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <utility>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

const char *subtype_owner = "_printer._sub._http._tcp.local.";

service_info printer_info()
{
    auto info = make_test_info();
    info.subtypes = {"_printer"};
    return info;
}

service_options announcing_subtypes()
{
    service_options opts;
    opts.announce_subtypes = true;
    return opts;
}

const sent_packet &only_goodbye(server_fixture &f)
{
    REQUIRE(count_goodbye_packets(f.sent()) == 1);
    REQUIRE(f.sent().size() == 1);
    return f.sent().front();
}

}

TEST_CASE("the stop goodbye withdraws the announced subtype PTRs", "[service_server][goodbye]")
{
    server_fixture f{printer_info(), announcing_subtypes()};
    f.go_live();
    f.clear_sent();

    f.stop();

    const auto &goodbye = only_goodbye(f);
    CHECK(has_rr_for(goodbye, dns_type::ptr, subtype_owner, "MyService._http._tcp.local."));
    CHECK(has_rr(goodbye, dns_type::ptr, "_http._tcp.local."));
    CHECK(has_rr(goodbye, dns_type::srv, "MyService._http._tcp.local."));
    CHECK(has_rr(goodbye, dns_type::txt, "MyService._http._tcp.local."));
}

TEST_CASE("a server stopped while re-probing after a live conflict withdraws what it announced",
          "[service_server][goodbye][conflict]")
{
    server_fixture f;
    f.go_live();
    f.inject(endpoint{"192.168.1.99", 5353}, make_conflict_response(make_test_info()));
    f.clear_sent();

    f.stop();

    const auto &goodbye = only_goodbye(f);
    CHECK(has_rr_for(goodbye, dns_type::ptr, "_http._tcp.local.", "MyService._http._tcp.local."));
    CHECK(has_rr(goodbye, dns_type::srv, "MyService._http._tcp.local."));
    CHECK(has_rr(goodbye, dns_type::txt, "MyService._http._tcp.local."));
    CHECK(has_rr(goodbye, dns_type::a, "myhost.local."));
}

TEST_CASE("a server stopped while probing a renamed identity withdraws the host records it announced",
          "[service_server][goodbye][update]")
{
    server_fixture f;
    f.go_live();
    f.update(renamed_info());
    f.clear_sent();

    f.stop();

    const auto &goodbye = only_goodbye(f);
    CHECK(has_rr(goodbye, dns_type::a, "myhost.local."));
    CHECK_FALSE(names_anything_with(goodbye, "MyService"));
    CHECK_FALSE(names_anything_with(goodbye, "Renamed"));
}

TEST_CASE("the stop goodbye never withdraws the service type enumeration PTR", "[service_server][goodbye]")
{
    service_options opts;
    opts.respond_to_meta_queries = true;
    server_fixture f{make_test_info(), std::move(opts)};
    f.go_live();
    f.clear_sent();

    f.stop();

    const auto &goodbye = only_goodbye(f);
    CHECK_FALSE(has_rr(goodbye, dns_type::ptr, "_services._dns-sd._udp.local."));
    CHECK_FALSE(names_anything_with(goodbye, "_services"));
}

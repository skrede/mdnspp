#include "probing_fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

const endpoint rival_host{"192.168.1.99", 5353};

std::vector<std::byte> winning_probe()
{
    service_info other = make_test_info();
    other.priority = 255;
    return build_probe_query(other);
}

service_info renamed_service()
{
    service_info info = make_test_info();
    info.service_name = "Renamed._http._tcp.local.";
    return info;
}

std::vector<std::byte> conflict_with(const service_info &info)
{
    service_info other = info;
    other.port = 9999;
    return build_dns_response(other, dns_type::srv, service_options{});
}

}

TEST_CASE("a conflicting response before the first probe is ignored at startup", "[service_server][conflict][early]")
{
    server_fixture f;
    f.start(record_into(f.ready));

    f.inject(rival_host, conflict_with(make_test_info()));
    advance_to_live(f.server);

    check_succeeded(f.ready);
}

TEST_CASE("a conflicting response before the first probe is ignored after a rename",
          "[service_server][conflict][early]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.start(record_into(f.ready));
    f.hear_after_first_probe(conflict_with(make_test_info()));
    REQUIRE(log.called);
    log.called = false;

    f.inject(rival_host, conflict_with(renamed_service()));

    CHECK_FALSE(log.called);
    advance_to_live(f.server);
    check_succeeded(f.ready);
}

TEST_CASE("a conflicting response while a lost tiebreak is deferred is ignored",
          "[service_server][conflict][early]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.start();
    f.fire();
    f.inject(rival_host, winning_probe());
    REQUIRE(log.type == conflict_type::tiebreak_deferred);

    f.inject(rival_host, conflict_with(make_test_info()));

    CHECK(log.type == conflict_type::tiebreak_deferred);
}

TEST_CASE("a conflicting response after the first probe is a conflict", "[service_server][conflict][early]")
{
    server_fixture f;
    f.start(record_into(f.ready));

    f.hear_after_first_probe(conflict_with(make_test_info()));

    check_failed_with(f.ready, mdns_error::probe_conflict);
}

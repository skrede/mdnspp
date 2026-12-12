#include "probing_fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <utility>

using namespace mdnspp;
using namespace mdnspp::detail;

namespace {

const endpoint peer{"192.168.1.99", 5353};

service_options probing_at_once(conflict_log &log)
{
    service_options opts = on_conflict_into(log, "Renamed._http._tcp.local.");
    opts.probe_initial_delay_max = std::chrono::milliseconds{0};
    opts.probe_defer_delay = std::chrono::milliseconds{100};
    return opts;
}

service_info same_instance_other_host()
{
    service_info other = make_test_info();
    other.hostname = "other.local.";
    other.addresses = {make_ip_address("10.0.0.1")};
    other.port = 9090;
    return other;
}

service_info other_instance_same_host(const char *address)
{
    service_info other = make_test_info();
    other.service_name = "Other._http._tcp.local.";
    other.addresses = {make_ip_address(address)};
    return other;
}

void probe_and_receive(server_fixture &f, const std::vector<std::byte> &probe)
{
    f.start();
    f.fire();
    f.inject(peer, probe);
}

}

TEST_CASE("a peer probe that loses on its unrelated host record but wins on our instance makes us defer",
          "[service_server][probe][tiebreaking][names]")
{
    conflict_log log;
    server_fixture f{make_test_info(), probing_at_once(log)};

    probe_and_receive(f, build_probe_query(same_instance_other_host()));

    REQUIRE(log.called);
    CHECK(log.type == conflict_type::tiebreak_deferred);
    CHECK(f.server.timer().has_pending());
}

TEST_CASE("a peer probe for our hostname only is decided by the address record: a higher address wins",
          "[service_server][probe][tiebreaking][names]")
{
    conflict_log log;
    server_fixture f{make_test_info(), probing_at_once(log)};

    probe_and_receive(f, build_probe_query(other_instance_same_host("192.168.1.200")));

    REQUIRE(log.called);
    CHECK(log.type == conflict_type::tiebreak_deferred);
}

TEST_CASE("a peer probe for our hostname only is decided by the address record: a lower address loses",
          "[service_server][probe][tiebreaking][names]")
{
    conflict_log log;
    server_fixture f{make_test_info(), probing_at_once(log)};

    probe_and_receive(f, build_probe_query(other_instance_same_host("192.168.1.5")));

    CHECK_FALSE(log.called);
}

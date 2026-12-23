#include "probing_fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

namespace {

const endpoint peer{"192.168.1.99", 5353};

bool is_query(const sent_packet &packet)
{
    return (flags_of(packet) & 0x8000) == 0;
}

service_info external_info()
{
    service_info info = make_test_info();
    info.host_ownership = mdnspp::host_ownership::external;
    return info;
}

service_info peer_on_our_host()
{
    service_info other = make_test_info();
    other.service_name = "Other._http._tcp.local.";
    other.txt_records = {service_txt{"path", "/zzz"}};
    other.addresses = {make_ip_address("10.0.0.7"), make_ip_address("2001:db8::7")};
    return other;
}

// Only the TXT and AAAA records compete in the tiebreak, and the larger TXT makes the peer the winner.
std::vector<std::byte> peer_winning_probe()
{
    service_info other = peer_on_our_host();
    other.addresses = {make_ip_address("2001:db8::7")};
    return build_probe_query(other);
}

std::vector<std::byte> peer_host_records()
{
    return build_dns_response(peer_on_our_host(), dns_type::any, {});
}

void check_no_probe_follows(server_fixture &f)
{
    f.clear_sent();
    f.fire(4);
    CHECK(std::ranges::none_of(f.sent(), is_query));
}

}

TEST_CASE("an external live server ignores a peer's address records for its hostname",
          "[service_server][ownership][conflict]")
{
    conflict_log log;
    server_fixture f{external_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.go_live();

    f.inject(peer, peer_host_records());

    CHECK_FALSE(log.called);
    check_no_probe_follows(f);
}

TEST_CASE("an external probing server ignores a peer's address records for its hostname",
          "[service_server][ownership][conflict]")
{
    conflict_log log;
    server_fixture f{external_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.start(record_into(f.ready));
    f.hear_after_first_probe(peer_host_records());
    advance_to_live(f.server);

    CHECK_FALSE(log.called);
    check_succeeded(f.ready);
}

TEST_CASE("an external probing server is not deferred by a peer's probe for its hostname",
          "[service_server][ownership][conflict]")
{
    conflict_log log;
    server_fixture f{external_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.start(record_into(f.ready));
    f.fire();

    f.inject(peer, peer_winning_probe());

    CHECK_FALSE(log.called);
    advance_to_live(f.server);
    check_succeeded(f.ready);
}

TEST_CASE("an owned live server re-probes on a peer's different address for its hostname",
          "[service_server][ownership][conflict]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.go_live();

    f.inject(peer, peer_host_records());

    CHECK_FALSE(log.called);
    f.clear_sent();
    f.fire();
    CHECK(std::ranges::any_of(f.sent(), is_query));
}

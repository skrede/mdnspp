#include "probing_fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

namespace {

const endpoint peer{"192.168.1.99", 5353};

service_options renaming_at_once(conflict_log &log)
{
    service_options opts = on_conflict_into(log, "Renamed._http._tcp.local.");
    opts.probe_initial_delay_max = std::chrono::milliseconds{0};
    return opts;
}

service_options withdrawing_options()
{
    service_options opts;
    opts.srv_ttl = std::chrono::seconds{0};
    opts.a_ttl = std::chrono::seconds{0};
    return opts;
}

std::vector<std::byte> withdrawn_port_response()
{
    service_info other = make_test_info();
    other.port = static_cast<uint16_t>(other.port + 1);
    return build_dns_response(other, dns_type::srv, withdrawing_options());
}

std::vector<std::byte> withdrawn_address_response()
{
    service_info other = make_test_info();
    other.addresses = {make_ip_address("10.0.0.7")};
    return build_dns_response(other, dns_type::a, withdrawing_options());
}

bool announces_name(server_fixture &f, const char *name)
{
    return std::ranges::any_of(f.sent(), [name](const sent_packet &packet)
    {
        return contains_record_where<record_srv>(packet.data, [name](const record_srv &srv)
        {
            return srv.name == name;
        });
    });
}

bool announces_address(server_fixture &f, const char *address)
{
    return std::ranges::any_of(f.sent(), [address](const sent_packet &packet)
    {
        return contains_record_where<record_a>(packet.data, [address](const record_a &a)
        {
            return a.address_string == address;
        });
    });
}

}

TEST_CASE("a zero-TTL record with a different port is no conflict while probing",
          "[service_server][conflict][probing][rfc6762-10.1]")
{
    conflict_log log;
    server_fixture f{make_test_info(), renaming_at_once(log)};
    f.start_recording();

    f.inject(peer, withdrawn_port_response());
    advance_to_live(f.server);

    CHECK_FALSE(log.called);
    CHECK(f.ready.calls == 1);
    CHECK_FALSE(f.ready.ec);
    CHECK(announces_name(f, "MyService._http._tcp.local."));
}

TEST_CASE("a zero-TTL address record with a different address is no hostname conflict while probing",
          "[service_server][conflict][probing][rfc6762-10.1]")
{
    conflict_log log;
    server_fixture f{make_test_info(), renaming_at_once(log)};
    f.start_recording();

    f.inject(peer, withdrawn_address_response());
    advance_to_live(f.server);

    CHECK_FALSE(log.called);
    CHECK(f.ready.calls == 1);
    CHECK_FALSE(f.ready.ec);
    CHECK(announces_address(f, "192.168.1.10"));
}

TEST_CASE("a simultaneous probe is tiebroken whatever the TTL of its authority records",
          "[service_server][probe][tiebreaking][rfc6762-8.2]")
{
    conflict_log log;
    service_info info = make_test_info();
    info.priority = 0;
    server_fixture f{info, renaming_at_once(log)};
    service_info winner = info;
    winner.priority = 255;

    f.start();
    f.fire();
    f.inject(peer, build_probe_query(winner, 0));

    CHECK(log.called);
    CHECK(log.type == conflict_type::tiebreak_deferred);
}

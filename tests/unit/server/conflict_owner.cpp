#include "probing_fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <utility>
#include <optional>
#include <algorithm>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

namespace {

struct asked
{
    conflict_owner owner;
    std::string name;
    conflict_type type;
};

struct owner_log
{
    std::vector<asked> calls;
};

service_options renaming_by_owner(owner_log &log, std::optional<std::string> host, std::optional<std::string> instance)
{
    service_options opts;
    opts.probe_initial_delay_max = std::chrono::milliseconds{0};
    opts.probe_defer_delay = std::chrono::milliseconds{100};
    opts.on_conflict = [&log, host = std::move(host), instance = std::move(instance)](const conflict_info &info)
        -> std::optional<std::string>
    {
        log.calls.push_back(asked{info.owner, std::string{info.name}, info.type});
        return info.owner == conflict_owner::hostname ? host : instance;
    };
    return opts;
}

bool packet_mentions(const sent_packet &packet, std::string_view text)
{
    const auto *first = reinterpret_cast<const char *>(packet.data.data());
    return std::string_view{first, packet.data.size()}.find(text) != std::string_view::npos;
}

bool announces_srv(server_fixture &f, const dns_name &instance, const dns_name &target)
{
    return std::ranges::any_of(f.sent(), [&](const sent_packet &packet)
    {
        return contains_record_where<record_srv>(packet.data, [&](const record_srv &srv)
        {
            return srv.name == instance && srv.srv_name == target;
        });
    });
}

service_info peer_probing_our_host(const char *address)
{
    service_info other = make_test_info();
    other.service_name = "Other._http._tcp.local.";
    other.addresses = {make_ip_address(address)};
    return other;
}

}

TEST_CASE("a hostname conflict asks for a hostname and renames the host", "[service_server][conflict][owner]")
{
    owner_log log;
    server_fixture f{make_test_info(), renaming_by_owner(log, "myhost-2.local.", std::nullopt)};
    f.start();
    f.hear_after_first_probe(hostname_conflict_response());

    REQUIRE(log.calls.size() == 1);
    CHECK(log.calls[0].owner == conflict_owner::hostname);
    CHECK(log.calls[0].name == "myhost.local.");
    f.fire();
    REQUIRE_FALSE(f.sent().empty());
    CHECK(packet_mentions(f.sent().back(), "myhost-2"));
    CHECK(packet_mentions(f.sent().back(), "MyService"));
    f.fire(3);
    CHECK(announces_srv(f, "MyService._http._tcp.local.", "myhost-2.local."));
}

TEST_CASE("an instance conflict asks for an instance name", "[service_server][conflict][owner]")
{
    owner_log log;
    server_fixture f{make_test_info(), renaming_by_owner(log, std::nullopt, "Renamed._http._tcp.local.")};
    f.start();
    f.hear_after_first_probe(make_conflict_response(make_test_info()));

    REQUIRE(log.calls.size() == 1);
    CHECK(log.calls[0].owner == conflict_owner::service_instance);
    CHECK(log.calls[0].name == "MyService._http._tcp.local.");
    f.fire();
    REQUIRE_FALSE(f.sent().empty());
    CHECK(packet_mentions(f.sent().back(), "Renamed"));
    CHECK(packet_mentions(f.sent().back(), "myhost"));
}

TEST_CASE("an instance and hostname conflict in one packet reports the instance first",
          "[service_server][conflict][owner]")
{
    owner_log log;
    server_fixture f{make_test_info(), renaming_by_owner(log, std::nullopt, std::nullopt)};
    service_info other = make_test_info();
    other.port = 9999;
    other.addresses = {make_ip_address("10.0.0.7")};
    f.start();
    f.hear_after_first_probe(build_dns_response(other, dns_type::any, service_options{}));

    REQUIRE(log.calls.size() == 1);
    CHECK(log.calls[0].owner == conflict_owner::service_instance);
}

TEST_CASE("a tiebreak lost on the hostname notifies with the hostname owner", "[service_server][conflict][owner]")
{
    owner_log log;
    server_fixture f{make_test_info(), renaming_by_owner(log, "myhost-2.local.", "Renamed._http._tcp.local.")};
    f.start();
    f.fire();

    f.inject(endpoint{"192.168.1.99", 5353}, build_probe_query(peer_probing_our_host("192.168.1.200")));

    REQUIRE(log.calls.size() == 1);
    CHECK(log.calls[0].owner == conflict_owner::hostname);
    CHECK(log.calls[0].name == "myhost.local.");
    CHECK(log.calls[0].type == conflict_type::tiebreak_deferred);
}

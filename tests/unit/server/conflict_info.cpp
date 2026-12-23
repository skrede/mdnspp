#include "probing_fixture.h"

#include "mdnspp/conflict_info.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <string>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <optional>
#include <algorithm>
#include <string_view>

using namespace mdnspp;
using namespace mdnspp::detail;
using namespace mdnspp::testing;

namespace {

struct seen_conflict
{
    seen_conflict()
        : calls{0}
        , owner{conflict_owner::hostname}
        , attempt{99}
        , type{conflict_type::tiebreak_deferred}
    {
    }

    uint32_t calls;
    std::string name;
    conflict_owner owner;
    uint32_t attempt;
    conflict_type type;
};

service_options recording_into(seen_conflict &seen, std::optional<std::string> rename)
{
    service_options opts;
    opts.probe_initial_delay_max = std::chrono::milliseconds{0};
    opts.on_conflict = [&seen, rename = std::move(rename)](const conflict_info &info) -> std::optional<std::string>
    {
        ++seen.calls;
        seen.name = std::string{info.name};
        seen.owner = info.owner;
        seen.attempt = info.attempt;
        seen.type = info.type;
        return rename;
    };
    return opts;
}

std::vector<std::byte> peer_winning_probe(const service_info &info)
{
    service_info other = info;
    other.priority = 255;
    return build_probe_query(other);
}

bool packet_mentions(const sent_packet &packet, std::string_view text)
{
    const auto *first = reinterpret_cast<const char *>(packet.data.data());
    return std::string_view{first, packet.data.size()}.find(text) != std::string_view::npos;
}

}

TEST_CASE("a probing conflict passes the instance name, owner, attempt and type",
          "[service_server][conflict][conflict_info]")
{
    seen_conflict seen;
    server_fixture f{make_test_info(), recording_into(seen, std::nullopt)};
    f.start();
    f.hear_after_first_probe(make_conflict_response(make_test_info()));

    REQUIRE(seen.calls == 1);
    CHECK(seen.name == "MyService._http._tcp.local.");
    CHECK(seen.owner == conflict_owner::service_instance);
    CHECK(seen.attempt == 0);
    CHECK(seen.type == conflict_type::name_conflict);
}

TEST_CASE("a lost tiebreak notifies with tiebreak_deferred and ignores the returned name",
          "[service_server][conflict][conflict_info]")
{
    seen_conflict seen;
    service_info info = make_test_info();
    info.priority = 0;
    server_fixture f{info, recording_into(seen, "Renamed._http._tcp.local.")};
    f.start();
    f.fire();

    f.inject(endpoint{"192.168.1.99", 5353}, peer_winning_probe(info));
    f.clear_sent();
    f.fire(2);

    REQUIRE(seen.calls == 1);
    CHECK(seen.type == conflict_type::tiebreak_deferred);
    CHECK(seen.owner == conflict_owner::service_instance);
    REQUIRE_FALSE(f.sent().empty());
    CHECK(packet_mentions(f.sent().back(), "MyService"));
    CHECK_FALSE(packet_mentions(f.sent().back(), "Renamed"));
}

TEST_CASE("to_string names each conflict owner", "[service_server][conflict][conflict_info]")
{
    CHECK(to_string(conflict_owner::service_instance) == "service_instance");
    CHECK(to_string(conflict_owner::hostname) == "hostname");
}

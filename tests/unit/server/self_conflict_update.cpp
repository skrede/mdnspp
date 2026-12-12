#include "probing_fixture.h"

#include "mdnspp/testing/test_clock.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <ranges>
#include <vector>
#include <cstddef>
#include <utility>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

const endpoint peer{"192.168.1.99", 5353};

bool is_query(const sent_packet &packet)
{
    return (flags_of(packet) & 0x8000) == 0;
}

std::vector<std::byte> last_announcement(server_fixture &f)
{
    auto it = std::ranges::find_if(f.sent() | std::views::reverse, [](const sent_packet &packet)
    {
        return contains_record<record_srv>(packet.data);
    });
    return it->data;
}

}

TEST_CASE("a pre-update announcement looped back after an update is not a conflict",
          "[service_server][conflict][update]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.go_live();
    auto earlier = last_announcement(f);
    f.update(test_info_on_port(9090));
    f.clear_sent();
    f.inject(peer, std::move(earlier));

    CHECK_FALSE(log.called);
    CHECK(std::ranges::none_of(f.sent(), is_query));
}

TEST_CASE("announcements of two earlier identities looped back after two updates are not conflicts",
          "[service_server][conflict][update]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.go_live();
    auto first = last_announcement(f);
    f.update(test_info_on_port(9090));
    auto second = last_announcement(f);
    f.update(test_info_on_port(9091));
    f.clear_sent();
    f.inject(peer, std::move(first));
    f.inject(peer, std::move(second));

    CHECK_FALSE(log.called);
    CHECK(std::ranges::none_of(f.sent(), is_query));
}

TEST_CASE("a looped-back announcement of the first identity is not a conflict after renaming and renaming back",
          "[service_server][conflict][update]")
{
    conflict_log log;
    service_info other = make_test_info();
    other.service_name = "Other._http._tcp.local.";
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.go_live();
    auto first = last_announcement(f);
    f.update(other);
    advance_to_live(f.server);
    f.update(test_info_on_port(9090));
    f.inject(peer, std::move(first));
    advance_to_live(f.server);

    CHECK_FALSE(log.called);
}

TEST_CASE("an announcement of an earlier identity looped back after ten seconds is a conflict",
          "[service_server][conflict][update]")
{
    conflict_log log;
    server_fixture f{make_test_info(), on_conflict_into(log, "Renamed._http._tcp.local.")};
    f.go_live();
    auto earlier = last_announcement(f);
    f.update(test_info_on_port(9090));
    mdnspp::testing::test_clock::advance(std::chrono::seconds(11));
    f.clear_sent();
    f.inject(peer, std::move(earlier));
    f.fire();

    CHECK_FALSE(log.called);
    REQUIRE_FALSE(f.sent().empty());
    CHECK(is_query(f.sent().front()));
}

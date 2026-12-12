#include "round_driver.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>
#include <algorithm>

using namespace mdnspp;
using namespace mdnspp::testing;

using namespace std::chrono_literals;

namespace {

service_options announcing(uint8_t count)
{
    service_options opts;
    opts.announce_count = count;
    return opts;
}

bool carries_new_txt(const std::vector<std::byte> &packet)
{
    return contains_record_where<record_txt>(packet, [](const record_txt &txt)
    {
        return std::ranges::any_of(txt.entries, [](const service_txt &entry) { return entry.key == "ver"; });
    });
}

void check_pending_round_untouched(server_fixture &f)
{
    CHECK(f.sent().empty());
    CHECK_FALSE(f.server.delay_timer().has_pending());
    REQUIRE(f.server.timer().has_pending());
    CHECK(f.server.timer().last_duration() == 1000ms);
}

}

TEST_CASE("an update inside the 64 s wait announces at once and starts a fresh round",
          "[service_server][update][announcing]")
{
    server_fixture f{make_test_info(), announcing(8)};
    f.start_recording();
    f.finish_probing();
    REQUIRE(fire_waits(f, 6) == waits{1s, 2s, 4s, 8s, 16s, 32s});
    test_clock::advance(7s);
    f.clear_sent();

    f.update(make_test_service());
    CHECK(f.sent().size() == 1);
    CHECK(f.server.timer().last_duration() == 1000ms);
    CHECK(fire_waits(f, 6) == waits{1s, 2s, 4s, 8s, 16s, 32s});
    CHECK_FALSE(f.ready.fired);
    CHECK(fire_waits(f) == waits{64s});

    CHECK(f.ready.calls == 1);
    CHECK(responses_to(f, mdns_group()).size() == 8);
    CHECK(std::ranges::all_of(responses_to(f, mdns_group()), carries_new_txt));
}

TEST_CASE("a completion queued before an update while announcing sends nothing",
          "[service_server][update][announcing]")
{
    server_fixture f{make_test_info(), announcing(4)};
    f.start_recording();
    f.finish_probing();
    fire_waits(f, 1);
    test_clock::advance(2s);
    auto stale = f.server.timer().expire();
    f.update(make_test_service());
    f.clear_sent();

    stale();

    check_pending_round_untouched(f);
}

TEST_CASE("a completion queued before a second update of a live server sends nothing", "[service_server][update]")
{
    server_fixture f{make_test_info(), announcing(3)};
    f.start_recording();
    f.finish_probing();
    fire_waits(f);
    check_succeeded(f.ready);
    test_clock::advance(1s);
    f.update(test_info_on_port(9090));
    test_clock::advance(1s);
    auto stale = f.server.timer().expire();
    f.update(make_test_service());
    f.clear_sent();

    stale();

    check_pending_round_untouched(f);
}

TEST_CASE("a TXT update 100 ms after an announcement holds the unchanged records to their second",
          "[service_server][update][announcing]")
{
    server_fixture f{make_test_info(), announcing(4)};
    round_driver d{f};
    f.start_recording();
    f.finish_probing();
    d.run_for(1000ms);
    test_clock::advance(100ms);
    f.update(make_test_service());
    d.settle();

    REQUIRE(d.sent_now().size() == 1);
    CHECK(count_of(d.sent_now(), dns_type::txt) == 1);
    d.run_for(900ms);
    CHECK(count_of(d.sent_now(), dns_type::txt) == 0);
    CHECK(count_of(d.sent_now(), dns_type::ptr) == 2);
    CHECK(count_of(d.sent_now(), dns_type::srv) + count_of(d.sent_now(), dns_type::a) == 2);
    d.run_for(30s);

    CHECK_FALSE(d.repeats_within_a_second());
    CHECK(f.ready.calls == 1);
}

TEST_CASE("an update of a live server announces at once and waits one interval", "[service_server][update]")
{
    server_fixture f;
    f.go_live();
    f.clear_sent();

    f.update(make_test_service());

    CHECK(f.sent().size() == 1);
    CHECK(f.server.timer().last_duration() == 1000ms);
}

TEST_CASE("an update while probing announces only once probing has finished", "[service_server][update][probing]")
{
    server_fixture f{make_test_info(), announcing(4)};
    f.start_recording();
    f.fire();
    f.update(make_test_service());
    CHECK(responses_to(f, mdns_group()).empty());

    f.fire(3);
    REQUIRE(responses_to(f, mdns_group()).size() == 1);
    CHECK(fire_waits(f) == waits{1s, 2s, 4s});
    CHECK(responses_to(f, mdns_group()).size() == 4);
    CHECK(std::ranges::all_of(responses_to(f, mdns_group()), carries_new_txt));
    CHECK(f.ready.calls == 1);
}

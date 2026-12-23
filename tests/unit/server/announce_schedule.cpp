#include "fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstddef>
#include <cstdint>

using namespace mdnspp;
using namespace mdnspp::testing;

using namespace std::chrono_literals;

namespace {

using waits = std::vector<std::chrono::milliseconds>;

constexpr std::size_t probe_packets = 3;

service_options announcing(uint8_t count, std::chrono::milliseconds interval = 1000ms)
{
    service_options opts;
    opts.announce_count = count;
    opts.announce_interval = interval;
    return opts;
}

waits announce_waits(server_fixture &f)
{
    waits observed;
    while(f.server.timer().has_pending())
    {
        observed.push_back(f.server.timer().last_duration());
        test_clock::advance(observed.back());
        f.fire();
    }
    return observed;
}

waits waits_after_probing(server_fixture &f)
{
    f.start_recording();
    f.finish_probing();
    return announce_waits(f);
}

}

TEST_CASE("four announcements wait one, two and four seconds", "[service_server][announcing][schedule]")
{
    server_fixture f{make_test_info(), announcing(4)};
    CHECK(waits_after_probing(f) == waits{1000ms, 2000ms, 4000ms});
    CHECK(f.sent().size() == probe_packets + 4);
    check_succeeded(f.ready);
}

TEST_CASE("eight announcements double the wait after each one", "[service_server][announcing][schedule]")
{
    server_fixture f{make_test_info(), announcing(8)};
    CHECK(waits_after_probing(f) == waits{1s, 2s, 4s, 8s, 16s, 32s, 64s});
    CHECK(f.sent().size() == probe_packets + 8);
    check_succeeded(f.ready);
}

TEST_CASE("a 1500 ms interval doubles from 1500 ms", "[service_server][announcing][schedule]")
{
    server_fixture f{make_test_info(), announcing(3, 1500ms)};
    CHECK(waits_after_probing(f) == waits{1500ms, 3000ms});
    CHECK(f.sent().size() == probe_packets + 3);
    check_succeeded(f.ready);
}

TEST_CASE("two announcements wait one announce_interval", "[service_server][announcing][schedule]")
{
    server_fixture f{make_test_info(), announcing(2)};
    CHECK(waits_after_probing(f) == waits{1000ms});
    CHECK(f.sent().size() == probe_packets + 2);
    check_succeeded(f.ready);
}

TEST_CASE("the announcements of an update double their waits", "[service_server][update][schedule]")
{
    server_fixture f{make_test_info(), announcing(3)};
    waits_after_probing(f);
    check_succeeded(f.ready);
    test_clock::advance(1s);
    f.clear_sent();

    f.update(test_info_on_port(9090));
    CHECK(announce_waits(f) == waits{1000ms, 2000ms});
    CHECK(f.sent().size() == 3);
}

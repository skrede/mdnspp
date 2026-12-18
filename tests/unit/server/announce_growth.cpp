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

constexpr std::size_t probe_packets = 3;

service_options growing(uint8_t count, double factor, std::chrono::milliseconds interval = 1000ms)
{
    service_options opts;
    opts.announce_count = count;
    opts.announce_interval = interval;
    opts.announce_growth_factor = factor;
    return opts;
}

waits waits_after_probing(server_fixture &f)
{
    f.start_recording();
    f.finish_probing();
    return fire_waits(f);
}

bool each_at_least_twice_the_previous(const waits &w)
{
    return std::ranges::adjacent_find(w, [](std::chrono::milliseconds previous, std::chrono::milliseconds next)
    {
        return next < 2 * previous;
    }) == w.end();
}

}

TEST_CASE("announce_growth_factor defaults to doubling", "[service_server][announcing][schedule]")
{
    CHECK(service_options{}.announce_growth_factor == 2.0);
}

TEST_CASE("a growth factor of 3.0 triples each wait", "[service_server][announcing][schedule]")
{
    server_fixture f{make_test_info(), growing(4, 3.0)};
    CHECK(waits_after_probing(f) == waits{1000ms, 3000ms, 9000ms});
    CHECK(f.sent().size() == probe_packets + 4);
    check_succeeded(f.ready);
}

TEST_CASE("a growth factor of 1.5 grows each wait by half", "[service_server][announcing][schedule]")
{
    server_fixture f{make_test_info(), growing(4, 1.5)};
    CHECK(waits_after_probing(f) == waits{1000ms, 1500ms, 2250ms});
    CHECK(f.sent().size() == probe_packets + 4);
    check_succeeded(f.ready);
}

TEST_CASE("a growth factor of 1.0 keeps the wait constant", "[service_server][announcing][schedule]")
{
    server_fixture f{make_test_info(), growing(3, 1.0)};
    CHECK(waits_after_probing(f) == waits{1000ms, 1000ms});
    CHECK(f.sent().size() == probe_packets + 3);
    check_succeeded(f.ready);
}

TEST_CASE("a growth factor of 2.5 rounds each wait up to a whole millisecond", "[service_server][announcing][schedule]")
{
    server_fixture f{make_test_info(), growing(4, 2.5, 1001ms)};
    const waits observed = waits_after_probing(f);
    CHECK(observed == waits{1001ms, 2503ms, 6258ms});
    CHECK(each_at_least_twice_the_previous(observed));
    CHECK(f.sent().size() == probe_packets + 4);
    check_succeeded(f.ready);
}

TEST_CASE("the announcements of an update grow by the factor", "[service_server][update][schedule]")
{
    server_fixture f{make_test_info(), growing(3, 3.0)};
    waits_after_probing(f);
    check_succeeded(f.ready);
    test_clock::advance(1s);
    f.clear_sent();

    f.update(test_info_on_port(9090));
    CHECK(fire_waits(f) == waits{1000ms, 3000ms});
    CHECK(f.sent().size() == 3);
}

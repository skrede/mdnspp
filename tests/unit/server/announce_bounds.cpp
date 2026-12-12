#include "round_driver.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <limits>
#include <utility>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;

using namespace std::chrono_literals;

namespace {

service_options bounded(std::chrono::milliseconds interval, double factor)
{
    service_options opts;
    opts.announce_interval = interval;
    opts.announce_growth_factor = factor;
    return opts;
}

std::error_code thrown_error(std::chrono::milliseconds interval, double factor)
{
    mock_executor ex;
    try
    {
        basic_service_server<mock_policy> server{ex, make_test_info(), bounded(interval, factor)};
    }
    catch(const std::system_error &e)
    {
        return e.code();
    }
    return {};
}

std::error_code reported_error(std::chrono::milliseconds interval, double factor)
{
    mock_executor ex;
    std::error_code ec;
    basic_service_server<mock_policy> server{ex, make_test_info(), bounded(interval, factor), {}, {}, ec};
    return ec;
}

void check_rejected(std::chrono::milliseconds interval, double factor)
{
    CHECK(thrown_error(interval, factor) == std::errc::invalid_argument);
    CHECK(reported_error(interval, factor) == std::errc::invalid_argument);
}

void check_accepted(std::chrono::milliseconds interval, double factor)
{
    CHECK_FALSE(thrown_error(interval, factor));
    CHECK_FALSE(reported_error(interval, factor));
}

}

TEST_CASE("an announce_growth_factor below 1.0 or above 4.0 is invalid", "[service_server][validation][growth]")
{
    check_rejected(1s, 0.99);
    check_rejected(1s, 4.01);
}

TEST_CASE("a NaN or infinite announce_growth_factor is invalid", "[service_server][validation][growth]")
{
    check_rejected(1s, std::numeric_limits<double>::quiet_NaN());
    check_rejected(1s, std::numeric_limits<double>::infinity());
}

TEST_CASE("announce_growth_factor accepts 1.0, 2.0 and 4.0", "[service_server][validation][growth]")
{
    check_accepted(1s, 1.0);
    check_accepted(1s, 2.0);
    check_accepted(1s, 4.0);
}

TEST_CASE("an announce_interval over one hour is invalid", "[service_server][validation][announce_interval]")
{
    check_rejected(1h + 1ms, 2.0);
}

TEST_CASE("an announce_interval of exactly one hour is accepted", "[service_server][validation][announce_interval]")
{
    check_accepted(1h, 2.0);
}

TEST_CASE("an announce_interval of 999 ms is still invalid", "[service_server][validation][announce_interval]")
{
    check_rejected(999ms, 2.0);
}

TEST_CASE("the longest schedule waits 4096 hours before its eighth announcement",
          "[service_server][announcing][schedule]")
{
    service_options opts = bounded(1h, 4.0);
    opts.announce_count = 8;
    server_fixture f{make_test_info(), std::move(opts)};
    f.start_recording();
    f.finish_probing();

    CHECK(fire_waits(f) == waits{1h, 4h, 16h, 64h, 256h, 1024h, 4096h});
    check_succeeded(f.ready);
}

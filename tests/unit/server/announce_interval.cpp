#include "helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;

using namespace std::chrono_literals;

namespace {

service_options announcing(std::chrono::milliseconds interval, uint8_t count)
{
    service_options opts;
    opts.announce_count = count;
    opts.announce_interval = interval;
    return opts;
}

std::error_code thrown_error(std::chrono::milliseconds interval, uint8_t count = 2)
{
    mock_executor ex;
    try
    {
        basic_service_server<mock_policy> server{ex, make_test_info(), announcing(interval, count)};
    }
    catch(const std::system_error &e)
    {
        return e.code();
    }
    return {};
}

std::error_code reported_error(std::chrono::milliseconds interval, uint8_t count = 2)
{
    mock_executor ex;
    std::error_code ec;
    basic_service_server<mock_policy> server{ex, make_test_info(), announcing(interval, count), {}, {}, ec};
    return ec;
}

void check_rejected(std::chrono::milliseconds interval, uint8_t count = 2)
{
    CHECK(thrown_error(interval, count) == std::errc::invalid_argument);
    CHECK(reported_error(interval, count) == std::errc::invalid_argument);
}

}

TEST_CASE("service_server rejects an announce_interval of 999 ms", "[service_server][validation][announce_interval]")
{
    check_rejected(999ms);
}

TEST_CASE("service_server rejects an announce_interval of 999 ms with three announcements",
          "[service_server][validation][announce_interval]")
{
    check_rejected(999ms, 3);
}

TEST_CASE("service_server accepts an announce_interval of exactly one second",
          "[service_server][validation][announce_interval]")
{
    CHECK_FALSE(thrown_error(1000ms));
    CHECK_FALSE(reported_error(1000ms));
}

TEST_CASE("service_server rejects a zero announce_interval", "[service_server][validation][announce_interval]")
{
    check_rejected(0ms);
}

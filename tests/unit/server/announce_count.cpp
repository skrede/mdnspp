#include "helpers.h"

#include <catch2/catch_test_macros.hpp>

#include <cstdint>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;

namespace {

service_options announcing(uint8_t count)
{
    return service_options{.announce_count = count};
}

std::error_code thrown_error(uint8_t count)
{
    mock_executor ex;
    try
    {
        basic_service_server<mock_policy> server{ex, make_test_info(), announcing(count)};
    }
    catch(const std::system_error &e)
    {
        return e.code();
    }
    return {};
}

std::error_code reported_error(uint8_t count)
{
    mock_executor ex;
    std::error_code ec;
    basic_service_server<mock_policy> server{ex, make_test_info(), announcing(count), {}, {}, ec};
    return ec;
}

void check_rejected(uint8_t count)
{
    CHECK(thrown_error(count) == std::errc::invalid_argument);
    CHECK(reported_error(count) == std::errc::invalid_argument);
}

void check_accepted(uint8_t count)
{
    CHECK_FALSE(thrown_error(count));
    CHECK_FALSE(reported_error(count));
}

}

TEST_CASE("service_server rejects a single announcement", "[service_server][validation][announce_count]")
{
    check_rejected(1);
}

TEST_CASE("service_server rejects nine announcements", "[service_server][validation][announce_count]")
{
    check_rejected(9);
}

TEST_CASE("service_server rejects 255 announcements", "[service_server][validation][announce_count]")
{
    check_rejected(255);
}

TEST_CASE("service_server rejects zero announcements", "[service_server][validation][announce_count]")
{
    check_rejected(0);
}

TEST_CASE("service_server accepts two and eight announcements", "[service_server][validation][announce_count]")
{
    check_accepted(2);
    check_accepted(8);
}

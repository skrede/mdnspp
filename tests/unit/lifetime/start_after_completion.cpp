#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"
#include "mdnspp/callback_types.h"
#include "mdnspp/basic_service_discovery.h"

#include "mdnspp/testing/mock_policy.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <system_error>

namespace {

using mdnspp::testing::mock_policy;
using mdnspp::testing::mock_executor;
using test_querier = mdnspp::basic_querier<mock_policy>;
using test_discovery = mdnspp::basic_service_discovery<mock_policy>;

struct counted_outcome
{
    counted_outcome()
        : calls{0}
        , ec{}
    {
    }

    template <typename Handler>
    Handler handler()
    {
        return [this](std::error_code result, auto &&...)
        {
            ++calls;
            ec = result;
        };
    }

    int32_t calls;
    std::error_code ec;
};

mdnspp::query_options quiet_query()
{
    return {.silence_timeout = std::chrono::milliseconds{500}};
}

void check_rejected_once(const counted_outcome &out)
{
    CHECK(out.calls == 1);
    CHECK(out.ec == std::errc::invalid_argument);
}

void check_completed_naturally(const counted_outcome &out)
{
    REQUIRE(out.calls == 1);
    REQUIRE_FALSE(out.ec);
}

}

TEST_CASE("a querier stopped after its query completed naturally rejects a new query with invalid_argument",
          "[lifetime][querier][one-shot]")
{
    mock_executor ex;
    test_querier q{ex, quiet_query()};
    counted_outcome first;
    counted_outcome second;
    REQUIRE(q.async_query("myhost.local.", mdnspp::dns_type::a, first.handler<mdnspp::querier_completion_handler>()));
    q.timer().fire();
    ex.drain_posted();
    check_completed_naturally(first);

    q.stop();
    ex.drain_posted();
    CHECK_FALSE(
        q.async_query("other.local.", mdnspp::dns_type::a, second.handler<mdnspp::querier_completion_handler>()));
    ex.drain_posted();
    check_rejected_once(second);
    CHECK(first.calls == 1);
}

TEST_CASE("a discovery stopped after a browse completed naturally rejects a new browse with invalid_argument",
          "[lifetime][discovery][one-shot]")
{
    mock_executor ex;
    test_discovery sd{ex, quiet_query()};
    counted_outcome first;
    counted_outcome second;
    REQUIRE(sd.async_browse("_http._tcp.local.", first.handler<mdnspp::browse_completion_handler>()));
    sd.timer().fire();
    ex.drain_posted();
    check_completed_naturally(first);

    sd.stop();
    ex.drain_posted();
    CHECK_FALSE(sd.async_browse("_http._tcp.local.", second.handler<mdnspp::browse_completion_handler>()));
    ex.drain_posted();
    check_rejected_once(second);
    CHECK(first.calls == 1);
}

TEST_CASE(
    "a discovery stopped after a type enumeration completed naturally rejects a new enumeration with invalid_argument",
    "[lifetime][discovery][one-shot]")
{
    mock_executor ex;
    test_discovery sd{ex, quiet_query()};
    counted_outcome first;
    counted_outcome second;
    sd.async_enumerate_types(first.handler<test_discovery::enumerate_handler>());
    sd.timer().fire();
    ex.drain_posted();
    check_completed_naturally(first);

    sd.stop();
    ex.drain_posted();
    sd.async_enumerate_types(second.handler<test_discovery::enumerate_handler>());
    ex.drain_posted();
    check_rejected_once(second);
    CHECK(first.calls == 1);
}

TEST_CASE("a discovery stopped after a natural browse rejects an enumeration with invalid_argument",
          "[lifetime][discovery][one-shot]")
{
    mock_executor ex;
    test_discovery sd{ex, quiet_query()};
    counted_outcome browsed;
    counted_outcome types;
    REQUIRE(sd.async_browse("_http._tcp.local.", browsed.handler<mdnspp::browse_completion_handler>()));
    sd.timer().fire();
    ex.drain_posted();
    check_completed_naturally(browsed);

    sd.stop();
    ex.drain_posted();
    sd.async_enumerate_types(types.handler<test_discovery::enumerate_handler>());
    ex.drain_posted();
    check_rejected_once(types);
}

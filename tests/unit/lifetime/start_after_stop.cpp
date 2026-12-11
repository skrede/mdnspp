#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"
#include "mdnspp/basic_observer.h"
#include "mdnspp/callback_types.h"
#include "mdnspp/monitor_options.h"
#include "mdnspp/observer_options.h"
#include "mdnspp/basic_service_monitor.h"
#include "mdnspp/basic_service_discovery.h"

#include "mdnspp/testing/test_clock.h"
#include "mdnspp/testing/mock_policy.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <cstdint>
#include <system_error>

namespace {

using mdnspp::testing::mock_policy;
using mdnspp::testing::mock_executor;
using query_done = mdnspp::querier_completion_handler;
using test_querier = mdnspp::basic_querier<mock_policy>;
using test_observer = mdnspp::basic_observer<mock_policy>;
using test_discovery = mdnspp::basic_service_discovery<mock_policy>;
using test_monitor = mdnspp::basic_service_monitor<mock_policy, mdnspp::testing::test_clock>;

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

void check_rejected(const counted_outcome &out, std::errc expected)
{
    CHECK(out.calls == 1);
    CHECK(out.ec == expected);
}

}

TEST_CASE("a querier stopped after its query ran rejects a new query with invalid_argument",
          "[lifetime][querier][one-shot]")
{
    mock_executor ex;
    test_querier q{ex, quiet_query()};
    counted_outcome first;
    counted_outcome second;
    REQUIRE(q.async_query("myhost.local.", mdnspp::dns_type::a, first.handler<query_done>()));
    q.stop();
    ex.drain_posted();
    REQUIRE(first.calls == 1);

    CHECK_FALSE(q.async_query("other.local.", mdnspp::dns_type::a, second.handler<query_done>()));
    CHECK(second.calls == 0);
    ex.drain_posted();
    check_rejected(second, std::errc::invalid_argument);
}

TEST_CASE("a querier whose query completed without stop rejects a new query with operation_in_progress",
          "[lifetime][querier][one-shot]")
{
    mock_executor ex;
    test_querier q{ex, quiet_query()};
    counted_outcome first;
    counted_outcome second;
    REQUIRE(q.async_query("myhost.local.", mdnspp::dns_type::a, first.handler<query_done>()));
    q.timer().fire();
    ex.drain_posted();
    REQUIRE(first.calls == 1);
    REQUIRE_FALSE(first.ec);

    CHECK_FALSE(q.async_query("other.local.", mdnspp::dns_type::a, second.handler<query_done>()));
    ex.drain_posted();
    check_rejected(second, std::errc::operation_in_progress);
}

TEST_CASE("an observer stopped after it observed rejects a new observe with invalid_argument",
          "[lifetime][observer][one-shot]")
{
    mock_executor ex;
    test_observer obs{ex, mdnspp::observer_options{}};
    counted_outcome first;
    counted_outcome second;
    REQUIRE(obs.async_observe(first.handler<mdnspp::observer_completion_handler>()));
    obs.stop();
    ex.drain_posted();
    REQUIRE(first.calls == 1);

    CHECK_FALSE(obs.async_observe(second.handler<mdnspp::observer_completion_handler>()));
    CHECK(second.calls == 0);
    ex.drain_posted();
    check_rejected(second, std::errc::invalid_argument);
}

TEST_CASE("an observer ended by a fatal receive error rejects a new observe with invalid_argument",
          "[lifetime][observer][fatal]")
{
    mock_executor ex;
    test_observer obs{ex, mdnspp::observer_options{}};
    counted_outcome first;
    counted_outcome second;
    REQUIRE(obs.async_observe(first.handler<mdnspp::observer_completion_handler>()));
    obs.socket().inject_error(std::make_error_code(std::errc::bad_file_descriptor));
    ex.drain_posted();
    REQUIRE(first.ec == std::errc::bad_file_descriptor);

    CHECK_FALSE(obs.async_observe(second.handler<mdnspp::observer_completion_handler>()));
    ex.drain_posted();
    check_rejected(second, std::errc::invalid_argument);
}

TEST_CASE("a monitor stopped after it started rejects a new start with invalid_argument",
          "[lifetime][monitor][one-shot]")
{
    mdnspp::testing::scoped_test_clock clock_scope;
    mock_executor ex;
    test_monitor mon{ex, mdnspp::monitor_options{}};
    counted_outcome first;
    counted_outcome second;
    mon.async_start(first.handler<mdnspp::monitor_completion_handler>());
    ex.drain_posted();
    mon.stop();
    ex.drain_posted();
    REQUIRE(first.calls == 1);

    mon.async_start(second.handler<mdnspp::monitor_completion_handler>());
    CHECK(second.calls == 0);
    ex.drain_posted();
    check_rejected(second, std::errc::invalid_argument);
}

TEST_CASE("a discovery stopped after a discover ran rejects browse and type enumeration with invalid_argument",
          "[lifetime][discovery][one-shot]")
{
    mock_executor ex;
    test_discovery sd{ex, quiet_query()};
    counted_outcome first;
    counted_outcome browsed;
    counted_outcome types;
    REQUIRE(sd.async_discover("_http._tcp.local.", first.handler<mdnspp::discovery_completion_handler>()));
    sd.stop();
    ex.drain_posted();
    REQUIRE(first.calls == 1);

    CHECK_FALSE(sd.async_browse("_http._tcp.local.", browsed.handler<mdnspp::browse_completion_handler>()));
    sd.async_enumerate_types(types.handler<test_discovery::enumerate_handler>());
    ex.drain_posted();
    check_rejected(browsed, std::errc::invalid_argument);
    check_rejected(types, std::errc::invalid_argument);
}

#include "querier/fixture.h"

#include <catch2/catch_test_macros.hpp>

#include <memory>
#include <cstdint>
#include <system_error>

using namespace mdnspp;
using namespace std::chrono_literals;

namespace {

using test_querier = mdnspp::basic_querier<mdnspp::testing::mock_policy>;

struct counted_outcome
{
    counted_outcome()
        : calls{0}
        , last{}
    {
    }

    mdnspp::querier_completion_handler handler()
    {
        return [this](std::error_code ec, std::vector<mdnspp::mdns_record_variant> results)
        {
            ++calls;
            last.fired = true;
            last.ec = ec;
            last.results = std::move(results);
        };
    }

    int32_t calls;
    query_outcome last;
};

struct completion_rig
{
    completion_rig()
        : ex{}
        , q{std::make_unique<test_querier>(ex, mdnspp::query_options{.silence_timeout = 500ms})}
    {
    }

    mdnspp::testing::mock_executor ex;
    std::unique_ptr<test_querier> q;
};

}

TEST_CASE("destroying a querier posts its pending completion with the collected records", "[lifetime][querier]")
{
    completion_rig rig;
    counted_outcome first;
    rig.q->socket().enqueue(make_a_response("myhost.local.", 192, 168, 1, 1));
    REQUIRE(rig.q->async_query("myhost.local.", dns_type::a, first.handler()));
    REQUIRE(first.calls == 0);

    rig.q.reset();
    CHECK(first.calls == 0);

    rig.ex.drain_posted();
    CHECK(first.calls == 1);
    CHECK(first.last.ec == std::errc::operation_canceled);
    check_single_a(first.last.results, "192.168.1.1");
}

TEST_CASE("a rejected second query still completes after the querier is destroyed", "[lifetime][querier]")
{
    completion_rig rig;
    counted_outcome first;
    counted_outcome second;
    CHECK(rig.q->async_query("myhost.local.", dns_type::a, first.handler()));
    CHECK_FALSE(rig.q->async_query("other.local.", dns_type::a, second.handler()));

    rig.q.reset();
    rig.ex.drain_posted();

    CHECK(second.calls == 1);
    CHECK(second.last.ec == std::errc::operation_in_progress);
    CHECK(second.last.results.empty());
    CHECK(first.calls == 1);
    CHECK(first.last.ec == std::errc::operation_canceled);
}

TEST_CASE("a query after stop and an unparsable name are rejected and complete after destruction",
          "[lifetime][querier]")
{
    completion_rig rig;
    counted_outcome bad_name;
    counted_outcome after_stop;
    CHECK_FALSE(rig.q->async_query("bad..name.", dns_type::a, bad_name.handler()));
    rig.q->stop();
    CHECK_FALSE(rig.q->async_query("myhost.local.", dns_type::a, after_stop.handler()));

    rig.q.reset();
    rig.ex.drain_posted();

    CHECK(bad_name.calls == 1);
    CHECK(bad_name.last.ec == mdnspp::mdns_error::invalid_name);
    CHECK(after_stop.calls == 1);
    CHECK(after_stop.last.ec == std::errc::invalid_argument);
}

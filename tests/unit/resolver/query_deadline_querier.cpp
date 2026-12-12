#include "querier/fixture.h"

#include "mdnspp/basic_querier.h"
#include "mdnspp/query_options.h"

#include <catch2/catch_test_macros.hpp>

#include <chrono>
#include <vector>
#include <cstdint>
#include <system_error>

using namespace mdnspp;
using namespace mdnspp::testing;
using namespace std::chrono_literals;

namespace {

struct completion_count
{
    completion_count()
        : calls{0}
        , ec{}
    {
    }

    mdnspp::querier_completion_handler handler()
    {
        return [this](std::error_code code, std::vector<mdnspp::mdns_record_variant>)
        {
            ++calls;
            ec = code;
        };
    }

    int calls;
    std::error_code ec;
};

void keep_relevant_responses_coming(querier_fixture &f, uint8_t count)
{
    for(uint8_t i = 1; i <= count; ++i)
        f.inject(make_a_response("myhost.local.", 192, 168, 1, i));
}

mdnspp::query_options zero_duration()
{
    return mdnspp::query_options{.max_duration = 0ms};
}

}

TEST_CASE("a query that keeps receiving relevant responses completes at max_duration", "[resolver_query_deadline]")
{
    querier_fixture f;
    f.query(record_into(f.done));
    keep_relevant_responses_coming(f, 5);
    REQUIRE_FALSE(f.done.fired);

    f.q.deadline_timer_for_test().fire();

    CHECK(f.done.fired);
    CHECK_FALSE(f.done.ec);
    CHECK(f.done.results.size() == 5);
}

TEST_CASE("a query completed by silence is not completed again by the deadline", "[resolver_query_deadline]")
{
    querier_fixture f;
    completion_count count;
    f.query(count.handler());
    keep_relevant_responses_coming(f, 1);

    f.fire_silence();
    REQUIRE(count.calls == 1);

    CHECK_FALSE(f.q.deadline_timer_for_test().has_pending());
    f.q.deadline_timer_for_test().fire();
    CHECK(count.calls == 1);
}

TEST_CASE("a query completed by the deadline is not completed again by silence", "[resolver_query_deadline]")
{
    querier_fixture f;
    completion_count count;
    f.query(count.handler());
    keep_relevant_responses_coming(f, 1);

    f.q.deadline_timer_for_test().fire();
    REQUIRE(count.calls == 1);

    f.fire_silence();
    CHECK(count.calls == 1);
}

TEST_CASE("querier stop cancels the deadline", "[resolver_query_deadline]")
{
    querier_fixture f;
    completion_count count;
    f.query(count.handler());

    f.q.stop();
    f.ex.drain_posted();
    REQUIRE(count.calls == 1);

    CHECK_FALSE(f.q.deadline_timer_for_test().has_pending());
    f.q.deadline_timer_for_test().fire();
    CHECK(count.calls == 1);
    CHECK(count.ec == std::errc::operation_canceled);
}

TEST_CASE("a non-positive max_duration is rejected by both querier constructor forms", "[resolver_query_deadline]")
{
    mock_executor ex;
    std::error_code ec;

    basic_querier<mock_policy> rejected{ex, zero_duration(), {}, {}, ec};

    CHECK(ec == std::errc::invalid_argument);
    CHECK_THROWS_AS((basic_querier<mock_policy>{ex, zero_duration()}), std::system_error);
}
